# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
import http.client
import json
import os
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

CFG = Config(retries={'max_attempts': 6, 'mode': 'standard'}, connect_timeout=5, read_timeout=20)
PHYS = 'day1-security-baseline'
DHMC = '/ssm/managed-instance/default-ec2-instance-management-role'
RULE = 'day1-baseline-forward-guardduty'
MONITOR = 'day1-baseline-services'
SUBSCRIPTION = 'day1-baseline-anomaly'
FSBP = 'standards/aws-foundational-security-best-practices/v/1.0.0'
SEVERITY = {'source': ['aws.guardduty'], 'detail-type': ['GuardDuty Finding'],
            'detail': {'severity': [{'numeric': ['>=', 7]}]}}


class Reported(Exception):
    """An error whose message is safe to show in the stack events."""


def cl(service, region):
    return boto3.client(service, region_name=region, config=CFG)


def code(e):
    return e.response['Error']['Code'] if isinstance(e, ClientError) else type(e).__name__


class Run:
    """Runs one step, records its result; a failed step never stops the others."""

    def __init__(self):
        self.done, self.warn = [], []

    def step(self, scope, name, fn, *args):
        try:
            self.done.append((scope, name, fn(*args) or 'ok'))
        except Exception as e:
            print('WARN', scope, name, repr(e))
            self.warn.append((scope, name, code(e)))

    def count(self, name):
        got = [r for _, n, r in self.done if n == name]
        return ' '.join(f'{k}={got.count(k)}' for k in sorted(set(got))) or 'none'


def retry(fn, codes, tries=6, wait=10):
    for i in range(tries):
        try:
            return fn()
        except ClientError as e:
            if code(e) not in codes or i == tries - 1:
                raise
            time.sleep(wait)


# ---------- account-wide ----------
def s3_block_public(p):
    cfg = dict.fromkeys(('BlockPublicAcls', 'IgnorePublicAcls', 'BlockPublicPolicy', 'RestrictPublicBuckets'), True)
    cl('s3control', p['HomeRegion']).put_public_access_block(AccountId=p['AccountId'], PublicAccessBlockConfiguration=cfg)


def cost_anomaly(p):
    ce = cl('ce', 'us-east-1')
    monitors = ce.get_anomaly_monitors()['AnomalyMonitors']
    arn = next((m['MonitorArn'] for m in monitors
                if m.get('MonitorType') == 'DIMENSIONAL' and m.get('MonitorDimension') == 'SERVICE'), None)
    result = 'existing-monitor'
    if not arn:
        arn = ce.create_anomaly_monitor(AnomalyMonitor={
            'MonitorName': MONITOR, 'MonitorType': 'DIMENSIONAL', 'MonitorDimension': 'SERVICE'})['MonitorArn']
        result = 'new-monitor'
    sub = {'SubscriptionName': SUBSCRIPTION, 'MonitorArnList': [arn], 'Frequency': 'IMMEDIATE',
           'Subscribers': [{'Type': 'SNS', 'Address': p['TopicArn']}],
           'ThresholdExpression': {'Dimensions': {'Key': 'ANOMALY_TOTAL_IMPACT_ABSOLUTE',
                                                  'MatchOptions': ['GREATER_THAN_OR_EQUAL'],
                                                  'Values': [str(p['AnomalyThreshold'])]}}}
    mine = [s for s in ce.get_anomaly_subscriptions()['AnomalySubscriptions'] if s['SubscriptionName'] == SUBSCRIPTION]
    if mine:
        ce.update_anomaly_subscription(
            SubscriptionArn=mine[0]['SubscriptionArn'], MonitorArnList=sub['MonitorArnList'], Frequency=sub['Frequency'],
            Subscribers=sub['Subscribers'], ThresholdExpression=sub['ThresholdExpression'])
    else:
        ce.create_anomaly_subscription(AnomalySubscription=sub)
    return result


def service_linked_role(service):
    try:
        boto3.client('iam', config=CFG).create_service_linked_role(AWSServiceName=service)
    except ClientError as e:
        if code(e) != 'InvalidInput':  # already exists
            raise


# ---------- every enabled region ----------
def ebs_encryption(region):
    cl('ec2', region).enable_ebs_encryption_by_default()


def imdsv2(region):
    cl('ec2', region).modify_instance_metadata_defaults(HttpTokens='required')


def guardduty(region):
    gd = cl('guardduty', region)
    ids = gd.list_detectors()['DetectorIds']
    if not ids:
        gd.create_detector(Enable=True, FindingPublishingFrequency='FIFTEEN_MINUTES')
        return 'new'
    if gd.get_detector(DetectorId=ids[0])['Status'] != 'ENABLED':
        gd.update_detector(DetectorId=ids[0], Enable=True)
        return 'reenabled'
    return 'existing'


def ai_protection(region):
    gd = cl('guardduty', region)
    det = gd.list_detectors()['DetectorIds'][0]
    status = {f['Name']: f['Status'] for f in gd.get_detector(DetectorId=det).get('Features', [])}.get('AI_PROTECTION')
    if status is None:  # not offered in this Region
        return 'unavailable'
    if status == 'ENABLED':
        return 'existing'
    gd.update_detector(DetectorId=det, Features=[{'Name': 'AI_PROTECTION', 'Status': 'ENABLED'}])
    return 'new'


def session_manager(region, role):
    ssm = cl('ssm', region)
    cur = ssm.get_service_setting(SettingId=DHMC)['ServiceSetting']
    if cur.get('SettingValue') == role:
        return 'ok'
    if cur.get('Status') == 'Customized':  # the account already uses its own role: keep it
        return 'existing'
    ssm.update_service_setting(SettingId=DHMC, SettingValue=role)
    return 'new'


def forward_findings(region, p):
    ev = cl('events', region)
    ev.put_rule(Name=RULE, State='ENABLED', EventPattern=json.dumps(SEVERITY),
                Description='Day-1 baseline: forward high-severity GuardDuty findings to ' + p['HomeRegion'])
    bus = f"arn:{p['Partition']}:events:{p['HomeRegion']}:{p['AccountId']}:event-bus/default"
    ev.put_targets(Rule=RULE, Targets=[{'Id': 'home', 'Arn': bus, 'RoleArn': p['ForwardRoleArn']}])


# ---------- home region + AdditionalRegions ----------
def config_recorder(region, p):
    cfg = cl('config', region)
    channel = {'name': 'default', 's3BucketName': p['LogBucket']}
    recorders = cfg.describe_configuration_recorders()['ConfigurationRecorders']
    if recorders:
        status = cfg.describe_configuration_recorder_status()['ConfigurationRecordersStatus']
        if status and status[0].get('recording'):
            return 'existing'
        name, result = recorders[0]['name'], 'restarted'
    else:
        role = f"arn:{p['Partition']}:iam::{p['AccountId']}:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig"
        group = {'allSupported': True, 'includeGlobalResourceTypes': region == p['HomeRegion']}
        retry(lambda: cfg.put_configuration_recorder(
            ConfigurationRecorder={'name': 'default', 'roleARN': role, 'recordingGroup': group}),
            ('InvalidRoleException', 'InsufficientPermissionsException'))
        name, result = 'default', 'new'
    if not cfg.describe_delivery_channels()['DeliveryChannels']:
        retry(lambda: cfg.put_delivery_channel(DeliveryChannel=channel),
              ('InsufficientDeliveryPolicyException', 'NoSuchBucketException'))
    cfg.start_configuration_recorder(ConfigurationRecorderName=name)
    return result


def security_hub(region, p):
    sh = cl('securityhub', region)
    result = 'existing'
    try:
        sh.enable_security_hub(EnableDefaultStandards=False, ControlFindingGenerator='SECURITY_CONTROL')
        result = 'new'
    except ClientError as e:
        if code(e) != 'ResourceConflictException':  # already enabled
            raise
    arn = f"arn:{p['Partition']}:securityhub:{region}::{FSBP}"
    enabled = retry(lambda: sh.get_enabled_standards(), ('InvalidAccessException',), wait=5)['StandardsSubscriptions']
    if arn not in [s['StandardsArn'] for s in enabled]:
        sh.batch_enable_standards(StandardsSubscriptionRequests=[{'StandardsArn': arn}])
    return result


def ensure(p):
    run = Run()
    home = p['HomeRegion']
    regions = sorted(r['RegionName'] for r in cl('ec2', home).describe_regions()['Regions'])
    full = [home] + [r for r in p.get('AdditionalRegions', []) if r and r != home]
    unknown = [r for r in full if r not in regions]
    if unknown:
        raise Reported('AdditionalRegions not enabled in this account: ' + ','.join(unknown)[:200])

    if p.get('BlockS3') == 'true':
        run.step('account', 's3-block-public', s3_block_public, p)
    run.step('account', 'cost-anomaly', cost_anomaly, p)
    run.step('account', 'config-role', service_linked_role, 'config.amazonaws.com')

    def one(region):
        run.step(region, 'ebs-encryption', ebs_encryption, region)
        run.step(region, 'imdsv2', imdsv2, region)
        run.step(region, 'guardduty', guardduty, region)
        if p.get('AiProtection') == 'true':
            run.step(region, 'ai-protection', ai_protection, region)
        run.step(region, 'session-manager', session_manager, region, p['DhmcRole'])
        if region != home:
            run.step(region, 'forward-findings', forward_findings, region, p)
        if region in full:
            run.step(region, 'config', config_recorder, region, p)
            run.step(region, 'security-hub', security_hub, region, p)

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(one, regions))

    soft = ('cost-anomaly', 'ai-protection')  # reported under Warnings, never fail the stack
    fatal = [w for w in run.warn if w[0] in (home, 'account') and w[1] not in soft]
    if fatal:
        raise Reported('Failed: ' + '; '.join('/'.join(w) for w in fatal)[:300])
    names = ('guardduty', 'ai-protection', 'security-hub', 'config', 'session-manager', 'ebs-encryption', 'imdsv2',
             'forward-findings', 's3-block-public', 'cost-anomaly')
    return {'Regions': str(len(regions)),
            'Summary': '; '.join(f'{n}: {run.count(n)}' for n in names if run.count(n) != 'none'),
            'Warnings': '; '.join('/'.join(w) for w in run.warn)[:1500] or 'none'}


def cleanup(p):
    """Stack deletion: remove what only this stack uses. Services and account settings stay enabled."""
    run = Run()
    home = p['HomeRegion']

    def one(region):
        def rule():
            ev = cl('events', region)
            try:
                ev.remove_targets(Rule=RULE, Ids=['home'])
                ev.delete_rule(Name=RULE)
            except ClientError as e:
                if code(e) != 'ResourceNotFoundException':
                    raise

        def setting():
            ssm = cl('ssm', region)
            if ssm.get_service_setting(SettingId=DHMC)['ServiceSetting'].get('SettingValue') == p['DhmcRole']:
                ssm.reset_service_setting(SettingId=DHMC)

        if region != home:
            run.step(region, 'forward-findings', rule)
        run.step(region, 'session-manager', setting)

    def anomaly():
        ce = cl('ce', 'us-east-1')
        for s in ce.get_anomaly_subscriptions()['AnomalySubscriptions']:
            if s['SubscriptionName'] == SUBSCRIPTION:
                ce.delete_anomaly_subscription(SubscriptionArn=s['SubscriptionArn'])
        for m in ce.get_anomaly_monitors()['AnomalyMonitors']:
            if m['MonitorName'] == MONITOR:
                ce.delete_anomaly_monitor(MonitorArn=m['MonitorArn'])

    regions = [r['RegionName'] for r in cl('ec2', home).describe_regions()['Regions']]
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(one, regions))
    run.step('account', 'cost-anomaly', anomaly)
    print('cleanup warnings:', run.warn)


def trusted(event, context):
    """Returns the properties to work with. Names of resources, the account, the partition and the home
    Region come from the function's own configuration, never from the event. The event is accepted only
    for this stack and only while CloudFormation is running an operation on it."""
    env, arn = os.environ, context.invoked_function_arn.split(':')
    own = {'Partition': arn[1], 'HomeRegion': arn[3], 'AccountId': arn[4], 'TopicArn': env['TOPIC_ARN'],
           'LogBucket': env['LOG_BUCKET'], 'DhmcRole': env['DHMC_ROLE'], 'ForwardRoleArn': env['FORWARD_ROLE_ARN']}
    given = event.get('ResourceProperties') or {}
    response_url(event)
    if event.get('RequestType') not in ('Create', 'Update', 'Delete') or event.get('StackId') != env['STACK_ID']:
        raise Reported('The request is not for this stack')
    differ = sorted(k for k, v in own.items() if k in given and given[k] != v)
    if differ:
        raise Reported('Unexpected value for: ' + ','.join(differ))
    stack = cl('cloudformation', own['HomeRegion']).describe_stacks(StackName=env['STACK_ID'])['Stacks'][0]
    if 'IN_PROGRESS' not in stack['StackStatus']:
        raise Reported('The stack has no operation in progress')
    regions = given.get('AdditionalRegions') or []
    try:
        threshold = float(given.get('AnomalyThreshold', 100))
    except (TypeError, ValueError):
        threshold = 0
    if not isinstance(regions, list) or not 1 <= threshold <= 1000000000:
        raise Reported('AdditionalRegions or AnomalyThreshold is not valid')
    own.update(AdditionalRegions=[str(r) for r in regions], AnomalyThreshold=f'{threshold:.2f}'.rstrip('0').rstrip('.'),
               BlockS3=str(given.get('BlockS3')), AiProtection=str(given.get('AiProtection')))
    return own


def response_url(event):
    url = urlsplit(event.get('ResponseURL') or '')
    if url.scheme != 'https' or not (url.hostname or '').endswith(('.amazonaws.com', '.amazonaws.com.cn')):
        raise Reported('The response URL is not an AWS HTTPS endpoint')
    return url


def respond(event, context, status, data, reason=None):
    """Sends the result to CloudFormation. The pre-signed response URL is never logged."""
    url = response_url(event)
    body = json.dumps({'Status': status, 'Reason': reason or 'See log stream ' + context.log_stream_name,
                       'PhysicalResourceId': PHYS, 'StackId': event['StackId'], 'RequestId': event['RequestId'],
                       'LogicalResourceId': event['LogicalResourceId'], 'NoEcho': False, 'Data': data})
    conn = http.client.HTTPSConnection(url.hostname, timeout=30)
    try:
        conn.request('PUT', url.path + '?' + url.query, body=body,
                     headers={'content-type': '', 'content-length': str(len(body))})
        print('response sent:', status, 'http', conn.getresponse().status)
    finally:
        conn.close()


def handler(event, context):
    print(json.dumps({'RequestType': event.get('RequestType'), 'Properties': sorted(event.get('ResourceProperties') or {})}))
    try:
        p = trusted(event, context)
        if event['RequestType'] == 'Delete':
            cleanup(p)
            data = {}
        else:
            data = ensure(p)
            print(json.dumps(data))
        respond(event, context, 'SUCCESS', data)
    except Exception as e:
        traceback.print_exc()  # the full detail stays in the function's log group
        reason = str(e) if isinstance(e, Reported) else type(e).__name__ + ': ' + code(e)
        respond(event, context, 'FAILED', {}, (reason + ' - see log stream ' + context.log_stream_name)[:400])
