# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Offline checks of the custom resource handler (no AWS call, no credentials needed):
a request is accepted only for this stack, only while a stack operation is in progress and only with
the resource names the function was configured with; the response URL is never printed."""
import contextlib, io, json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', 'src'))
os.environ.setdefault('AWS_DEFAULT_REGION', 'us-east-1')
import fn

ACCT, HOME = '123456789012', 'ap-southeast-1'
STACK = f'arn:aws:cloudformation:{HOME}:{ACCT}:stack/baseline/11111111-1111-1111-1111-111111111111'
URL = 'https://cloudformation-custom-resource-response-apsoutheast1.s3.amazonaws.com/path?X-Amz-Signature=SECRETSIGNATURE'
OWN = {'TOPIC_ARN': f'arn:aws:sns:{HOME}:{ACCT}:alerts', 'LOG_BUCKET': 'baseline-logbucket', 'DHMC_ROLE': 'baseline-SessionManagerRole',
       'FORWARD_ROLE_ARN': f'arn:aws:iam::{ACCT}:role/baseline-ForwardRole', 'STACK_ID': STACK}
os.environ.update(OWN)


class Ctx:
    invoked_function_arn = f'arn:aws:lambda:{HOME}:{ACCT}:function:baseline'
    log_stream_name = '2026/01/01/[$LATEST]stream'


class Cfn:
    status = 'UPDATE_IN_PROGRESS'

    def describe_stacks(self, StackName):
        if StackName != STACK:
            raise ValueError('unexpected stack ' + StackName)
        return {'Stacks': [{'StackStatus': self.status}]}


CALLS, SENT = [], []
fn.cl = lambda service, region: Cfn() if service == 'cloudformation' else (_ for _ in ()).throw(AssertionError('unexpected client ' + service))
fn.ensure = lambda p: CALLS.append(('ensure', p)) or {'Summary': 'ok'}
fn.cleanup = lambda p: CALLS.append(('cleanup', p))


class Conn:
    def __init__(self, host, timeout=None):
        self.host = host

    def request(self, method, path, body=None, headers=None):
        SENT.append((self.host, method, json.loads(body)))

    def getresponse(self):
        return type('R', (), {'status': 200})()

    def close(self):
        pass


fn.http.client.HTTPSConnection = Conn


def event(rtype='Update', **over):
    props = {'HomeRegion': HOME, 'AccountId': ACCT, 'Partition': 'aws', 'AdditionalRegions': [''], 'LogBucket': OWN['LOG_BUCKET'],
             'TopicArn': OWN['TOPIC_ARN'], 'AnomalyThreshold': '100', 'BlockS3': 'true', 'AiProtection': 'false',
             'DhmcRole': OWN['DHMC_ROLE'], 'ForwardRoleArn': OWN['FORWARD_ROLE_ARN'], 'ReapplyToken': '1'}
    props.update(over.pop('props', {}))
    e = {'RequestType': rtype, 'StackId': STACK, 'RequestId': 'r-1', 'LogicalResourceId': 'Baseline', 'ResponseURL': URL, 'ResourceProperties': props}
    e.update(over)
    return e


def run(e, stack_status='UPDATE_IN_PROGRESS'):
    """Returns (called function or None, response status, reason, everything printed)."""
    del CALLS[:], SENT[:]
    Cfn.status = stack_status
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        try:
            fn.handler(e, Ctx())
        except Exception as x:  # the handler may refuse to answer a URL that is not an AWS endpoint
            print('raised', type(x).__name__, x)
    body = SENT[-1][2] if SENT else {}
    return (CALLS[0][0] if CALLS else None), body.get('Status'), body.get('Reason', ''), out.getvalue()


CASES = [
    ('genuine update', event(), 'UPDATE_IN_PROGRESS', 'ensure', 'SUCCESS'),
    ('genuine delete', event('Delete'), 'DELETE_IN_PROGRESS', 'cleanup', 'SUCCESS'),
    ('delete during rollback', event('Delete'), 'ROLLBACK_IN_PROGRESS', 'cleanup', 'SUCCESS'),
    ('forged: other stack id', event(StackId=STACK.replace('baseline', 'other')), 'UPDATE_IN_PROGRESS', None, 'FAILED'),
    ('forged: no stack operation running', event('Delete'), 'UPDATE_COMPLETE', None, 'FAILED'),
    ('forged: other topic', event(props={'TopicArn': f'arn:aws:sns:{HOME}:999999999999:evil'}), 'UPDATE_IN_PROGRESS', None, 'FAILED'),
    ('forged: other log bucket', event(props={'LogBucket': 'evil-bucket'}), 'UPDATE_IN_PROGRESS', None, 'FAILED'),
    ('forged: other account', event(props={'AccountId': '999999999999'}), 'UPDATE_IN_PROGRESS', None, 'FAILED'),
    ('forged: other role', event(props={'DhmcRole': 'evil-role'}), 'UPDATE_IN_PROGRESS', None, 'FAILED'),
    ('forged: unknown request type', event('Purge'), 'UPDATE_IN_PROGRESS', None, 'FAILED'),
    ('invalid threshold', event(props={'AnomalyThreshold': 'abc'}), 'UPDATE_IN_PROGRESS', None, 'FAILED'),
    ('response URL outside AWS', event(ResponseURL='https://example.com/x?sig=SECRETSIGNATURE'), 'UPDATE_IN_PROGRESS', None, None),
]
bad = 0
for name, e, status, want_call, want_status in CASES:
    call, got, reason, printed = run(e, status)
    leaks = 'SECRETSIGNATURE' in printed or 'X-Amz-Signature' in printed
    ok = call == want_call and got == want_status and not leaks
    bad += not ok
    print(f"{'ok      ' if ok else 'MISMATCH'} {name:36} called={call} response={got} {reason[:70]}")

# an unexpected error reports its type only; the service error text stays in the log
fn.ensure = lambda p: (_ for _ in ()).throw(fn.ClientError({'Error': {'Code': 'AccessDenied', 'Message': 'User arn:aws:sts::123456789012:assumed-role/x is not authorized'}}, 'DescribeRegions'))
call, got, reason, printed = run(event())
ok = got == 'FAILED' and reason.startswith('ClientError: AccessDenied') and 'assumed-role' not in reason
bad += not ok
print(f"{'ok      ' if ok else 'MISMATCH'} {'service error text not in the reason':36} response={got} {reason[:70]}")
print('mismatches:', bad)
sys.exit(1 if bad else 0)
