# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
SUCCESS, FAILED = 'SUCCESS', 'FAILED'
SENT = []
def send(event, context, status, data, physicalResourceId=None, noEcho=False, reason=None):
    SENT.append((status, data, physicalResourceId, reason))
