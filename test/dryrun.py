# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Runs fn.py locally. Read calls go to the real account; every mutating call is validated
against the API model by botocore and then intercepted (nothing is sent)."""
import sys, os, json, collections, threading
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE); sys.path.insert(0, os.path.join(HERE, '..', 'src'))
import boto3
mode = sys.argv[1]            # real | fresh
rtype = sys.argv[2]           # Create | Delete
home = sys.argv[3]
MUT = collections.Counter(); LOCK = threading.Lock(); SAMPLE = {}
class H: status_code = 200
FRESH = {  # responses of a brand-new account
    'ListDetectors': {'DetectorIds': []},
    'DescribeConfigurationRecorders': {'ConfigurationRecorders': []},
    'DescribeDeliveryChannels': {'DeliveryChannels': []},
    'GetAnomalyMonitors': {'AnomalyMonitors': []},
    'GetAnomalySubscriptions': {'AnomalySubscriptions': []},
    'GetEnabledStandards': {'StandardsSubscriptions': []},
    'GetServiceSetting': {'ServiceSetting': {'SettingValue': '$None', 'Status': 'Default'}},
}
CANNED = {'CreateAnomalyMonitor': {'MonitorArn': 'arn:aws:ce::123456789012:anomalymonitor/fake'}}
STACK = 'arn:aws:cloudformation:%s:123456789012:stack/dryrun/00000000-0000-0000-0000-000000000000'
def before(model, params, **kw):
    n = model.name
    if n == 'DescribeStacks': return H(), {'Stacks': [{'StackStatus': 'UPDATE_IN_PROGRESS'}]}  # the stack is fictitious
    if n.startswith(('Describe', 'List', 'Get')):
        if mode == 'fresh' and n in FRESH: return H(), dict(FRESH[n])
        return None
    with LOCK:
        key = model.service_model.service_name + ':' + n
        MUT[key] += 1
        SAMPLE.setdefault(key, params.get('body') or params.get('url_path'))
    return H(), dict(CANNED.get(n, {}))
boto3.setup_default_session()
boto3.DEFAULT_SESSION.events.register('before-call', before)
import fn
SENT = []
fn.respond = lambda event, context, status, data, reason=None: SENT.append((status, data, reason))
acct = boto3.client('sts').get_caller_identity()['Account']
props = {'HomeRegion': home, 'AccountId': acct, 'Partition': 'aws', 'AdditionalRegions': sys.argv[4].split(',') if len(sys.argv) > 4 else [''],
         'LogBucket': 'fake-log-bucket', 'TopicArn': f'arn:aws:sns:{home}:{acct}:fake', 'AnomalyThreshold': '100', 'BlockS3': 'true',
         'DhmcRole': 'stack-SessionManagerRole-FAKE', 'ForwardRoleArn': f'arn:aws:iam::{acct}:role/fake-forward', 'ReapplyToken': '1', 'AiProtection': sys.argv[5] if len(sys.argv) > 5 else 'false'}
class Ctx:
    invoked_function_arn = f'arn:aws:lambda:{home}:{acct}:function:dryrun'
    log_stream_name = 'dryrun'
os.environ.update(STACK_ID=STACK % home, TOPIC_ARN=props['TopicArn'], LOG_BUCKET=props['LogBucket'], DHMC_ROLE=props['DhmcRole'], FORWARD_ROLE_ARN=props['ForwardRoleArn'])
import time; t = time.time()
fn.handler({'RequestType': rtype, 'StackId': STACK % home, 'ResourceProperties': props}, Ctx())
print('--- elapsed %.1fs' % (time.time() - t))
print('--- response:', json.dumps(SENT[-1], indent=1)[:1800])
print('--- intercepted mutating calls:')
for k, v in sorted(MUT.items()): print('  %3d  %-45s %s' % (v, k, str(SAMPLE[k])[:150]))
