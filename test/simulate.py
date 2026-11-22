# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""IAM policy simulator (read-only) for the three shapes of the Bedrock source restriction."""
import json, boto3, itertools
iam = boto3.client('iam')
ALLOW = json.dumps({'Version': '2012-10-17', 'Statement': [{'Effect': 'Allow', 'Action': 'bedrock:InvokeModel*', 'Resource': '*'}]})
CIDR, VPCE = ['203.0.113.0/24'], ['vpce-0123456789abcdef0']
def deny(cidr, vpce):
    c = {'Bool': {'aws:ViaAWSService': 'false'}}
    if cidr: c['NotIpAddress'] = {'aws:SourceIp': CIDR}
    if vpce: c['StringNotEquals'] = {'aws:SourceVpce': VPCE}
    return json.dumps({'Version': '2012-10-17', 'Statement': [{'Effect': 'Deny', 'Action': 'bedrock:InvokeModel*', 'Resource': '*', 'Condition': c}]})
def ctx(ip=None, vpce=None, via='false'):
    e = [{'ContextKeyName': 'aws:ViaAWSService', 'ContextKeyValues': [via], 'ContextKeyType': 'boolean'}]
    if ip: e.append({'ContextKeyName': 'aws:SourceIp', 'ContextKeyValues': [ip], 'ContextKeyType': 'ip'})
    if vpce: e.append({'ContextKeyName': 'aws:SourceVpce', 'ContextKeyValues': [vpce], 'ContextKeyType': 'string'})
    return e
CASES = [('allowed IP', ctx(ip='203.0.113.10')), ('other IP', ctx(ip='198.51.100.7')),
         ('allowed VPC endpoint', ctx(vpce=VPCE[0])), ('other VPC endpoint', ctx(vpce='vpce-0fffffffffffffff0')),
         ('AWS service on your behalf', ctx(ip='198.51.100.7', via='true'))]
EXPECT = {('cidr', 'allowed IP'): 'allowed', ('cidr', 'other IP'): 'explicitDeny', ('cidr', 'allowed VPC endpoint'): 'explicitDeny', ('cidr', 'other VPC endpoint'): 'explicitDeny',
          ('vpce', 'allowed IP'): 'explicitDeny', ('vpce', 'other IP'): 'explicitDeny', ('vpce', 'allowed VPC endpoint'): 'allowed', ('vpce', 'other VPC endpoint'): 'explicitDeny',
          ('both', 'allowed IP'): 'allowed', ('both', 'other IP'): 'explicitDeny', ('both', 'allowed VPC endpoint'): 'allowed', ('both', 'other VPC endpoint'): 'explicitDeny'}
bad = 0
for shape, d in (('cidr', deny(True, False)), ('vpce', deny(False, True)), ('both', deny(True, True))):
    for name, c in CASES:
        for action in ('bedrock:InvokeModel', 'bedrock:InvokeModelWithResponseStream'):
            r = iam.simulate_custom_policy(PolicyInputList=[ALLOW, d], ActionNames=[action], ContextEntries=c)['EvaluationResults'][0]['EvalDecision']
            want = EXPECT.get((shape, name), 'allowed')
            flag = 'ok' if r == want else 'MISMATCH'; bad += r != want
            if action.endswith('Model') or flag != 'ok': print(f'{shape:5} {name:28} {r:13} {flag}')
print('mismatches:', bad)
