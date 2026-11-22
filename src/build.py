# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
"""Builds ../day1-security-baseline.yaml: inlines fn.py into template.src.yaml (Code.ZipFile)."""
import os

HERE = os.path.dirname(os.path.abspath(__file__))
src = open(os.path.join(HERE, 'template.src.yaml'), encoding='utf-8').read()
fn = open(os.path.join(HERE, 'fn.py'), encoding='utf-8').read()
code = ''.join((' ' * 10 + line if line.strip() else '\n') for line in fn.splitlines(True)).rstrip('\n')
out = src.replace('__CODE__', code)
if not out.isascii():
    raise SystemExit('template must be ASCII: CloudFormation replaces other characters with ?')
open(os.path.join(HERE, '..', 'day1-security-baseline.yaml'), 'w', encoding='utf-8').write(out)
print('bytes', len(out.encode('utf-8')), '| code chars', len(fn))
