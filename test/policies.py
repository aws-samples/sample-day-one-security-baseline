# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Renders every IAM policy document in the built template with placeholder values and runs
IAM Access Analyzer ValidatePolicy on each one (read-only API call).

Covers: identity policies (inline and managed), role trust policies and resource policies.
Requires: boto3, cfn-lint (for its CloudFormation YAML loader) and AWS credentials that allow
access-analyzer:ValidatePolicy.

Usage: python test/policies.py            # exit code = number of findings
"""
import json
import os
import sys
import warnings

import boto3

warnings.simplefilter('ignore')
from cfnlint.decode import cfn_yaml  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
TEMPLATE = cfn_yaml.load(os.path.join(HERE, '..', 'day1-security-baseline.yaml'))
ACCT, REGION = '123456789012', 'us-east-1'  # placeholders, not a real account
ARN = {'LogBucket': 'arn:aws:s3:::day1-logbucket-example',
       'AccessLogBucket': 'arn:aws:s3:::day1-accesslogbucket-example',
       'SessionManagerRole': f'arn:aws:iam::{ACCT}:role/day1-SessionManagerRole-EXAMPLE',
       'ForwardRole': f'arn:aws:iam::{ACCT}:role/day1-ForwardRole-EXAMPLE',
       'BaselineFunctionLogGroup': f'arn:aws:logs:{REGION}:{ACCT}:log-group:day1-BaselineFunctionLogGroup-EXAMPLE:*',
       'BaselineKey': f'arn:aws:kms:{REGION}:{ACCT}:key/11111111-2222-3333-4444-555555555555'}
REF = {'AWS::AccountId': ACCT, 'AWS::Region': REGION, 'AWS::Partition': 'aws', 'AWS::StackName': 'day1',
       'AlertTopic': f'arn:aws:sns:{REGION}:{ACCT}:day1-AlertTopic-EXAMPLE',
       'BedrockAllowedCidrs': ['203.0.113.10/32'], 'BedrockAllowedVpcEndpoints': ['vpce-0123456789abcdef0']}
NO_VALUE = object()


def render(node, pick=1):
    """Resolves Ref / Fn::GetAtt / Fn::Sub / Fn::If with the placeholders above.
    pick=1 takes the 'true' branch of every Fn::If, pick=2 the 'false' branch."""
    if isinstance(node, dict):
        if len(node) == 1:
            key, value = next(iter(node.items()))
            if key == 'Ref':
                return NO_VALUE if value == 'AWS::NoValue' else REF[value]
            if key == 'Fn::GetAtt':
                return ARN[value[0] if isinstance(value, list) else value.split('.')[0]]
            if key == 'Fn::Sub':
                text = value
                for name, val in {**REF, **{n + '.Arn': a for n, a in ARN.items()}}.items():
                    if isinstance(val, str):
                        text = text.replace('${' + name + '}', val)
                if '${' in text:
                    raise ValueError('unresolved reference: ' + text)
                return text
            if key == 'Fn::If':
                return render(value[pick], pick)
        rendered = ((k, render(v, pick)) for k, v in node.items())
        return {k: v for k, v in rendered if v is not NO_VALUE}
    if isinstance(node, list):
        return [render(item, pick) for item in node]
    return node


def documents():
    res = TEMPLATE['Resources']
    for role in ('BaselineFunctionRole', 'ForwardRole', 'SessionManagerRole'):
        props = res[role]['Properties']
        yield (f'{role} trust policy', 'RESOURCE_POLICY', 'AWS::IAM::AssumeRolePolicyDocument',
               render(props['AssumeRolePolicyDocument']))
        for inline in props.get('Policies', []):
            yield (f"{role} inline policy {inline['PolicyName']}", 'IDENTITY_POLICY', None,
                   render(inline['PolicyDocument']))
    bedrock = res['BedrockSourceRestriction']['Properties']['PolicyDocument']
    both = render(bedrock, 1)
    yield 'BedrockSourceRestriction (IP ranges and VPC endpoints)', 'IDENTITY_POLICY', None, both
    for label, drop in (('IP ranges only', 'StringNotEquals'), ('VPC endpoints only', 'NotIpAddress')):
        doc = json.loads(json.dumps(both))
        del doc['Statement'][0]['Condition'][drop]
        yield f'BedrockSourceRestriction ({label})', 'IDENTITY_POLICY', None, doc
    yield ('LogBucketPolicy', 'RESOURCE_POLICY', 'AWS::S3::Bucket',
           render(res['LogBucketPolicy']['Properties']['PolicyDocument']))
    yield ('AccessLogBucketPolicy', 'RESOURCE_POLICY', 'AWS::S3::Bucket',
           render(res['AccessLogBucketPolicy']['Properties']['PolicyDocument']))
    # KMS keys and SNS topics are not among the resource types ValidatePolicy knows; validated as generic resource policies
    yield ('BaselineKey key policy', 'RESOURCE_POLICY', None,
           render(res['BaselineKey']['Properties']['KeyPolicy']))
    # SNS topics are not among the resource types ValidatePolicy knows; validated as a generic resource policy
    yield ('AlertTopicPolicy', 'RESOURCE_POLICY', None,
           render(res['AlertTopicPolicy']['Properties']['PolicyDocument']))


def main():
    client = boto3.client('accessanalyzer', region_name='us-east-1')
    total = 0
    for name, policy_type, resource_type, doc in documents():
        text = json.dumps(doc, indent=2)
        extra = {'validatePolicyResourceType': resource_type} if resource_type else {}
        findings = client.validate_policy(policyDocument=text, policyType=policy_type, **extra)['findings']
        total += len(findings)
        print(f'=== {name}  [{policy_type}{" / " + resource_type if resource_type else ""}]  findings: {len(findings)}')
        for f in findings:
            print(f"    {f['findingType']} {f['issueCode']}: {f['findingDetails']}")
        print(text)
        print()
    print(f'total findings: {total}')
    return total


if __name__ == '__main__':
    sys.exit(main())
