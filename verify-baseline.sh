#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
#
# Day-1 security baseline - verification script (read-only, changes nothing)
# Usage:   bash verify-baseline.sh <home-region>      e.g. bash verify-baseline.sh ap-southeast-1
# Runs in: AWS CloudShell, or any shell with AWS CLI v2 and credentials configured
# Exit code: number of items that are not done or could not be checked (0 = all passed); 2 = could not run
# A call that fails (missing permission, throttling, expired credentials) is reported as "could not check",
# never as passed.
set -u
HOME_REGION="${1:-${AWS_REGION:-${AWS_DEFAULT_REGION:-}}}"
if [ -z "$HOME_REGION" ]; then echo "Usage: bash $0 <home-region>"; exit 2; fi
q() { aws "$@" --output text 2>/dev/null; }

ACCT=$(q sts get-caller-identity --query Account) || { echo "Cannot read the account identity. Check your credentials."; exit 2; }
REGIONS=$(q ec2 describe-regions --region "$HOME_REGION" --query 'Regions[].RegionName')
if [ -z "$REGIONS" ]; then echo "Cannot list Regions. Check the home Region name and your permissions."; exit 2; fi
N=$(printf '%s\n' "$REGIONS" | wc -w | tr -d ' ')
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
DHMC=/ssm/managed-instance/default-ec2-instance-management-role

echo "Account $ACCT    home Region $HOME_REGION    enabled Regions: $N"
echo "Checking every Region, this takes about a minute ..."

# ---- per-Region collection (in parallel) ----
for r in $REGIONS; do
  (
    gd=no
    if ! d=$(q guardduty list-detectors --region "$r" --query 'DetectorIds[0]'); then gd=ERR
    elif [ -n "$d" ] && [ "$d" != "None" ]; then
      if ! st=$(q guardduty get-detector --region "$r" --detector-id "$d" --query Status); then gd=ERR
      elif [ "$st" = "ENABLED" ]; then gd=yes; fi
    fi
    ebs=$(q ec2 get-ebs-encryption-by-default --region "$r" --query EbsEncryptionByDefault) || ebs=ERR
    imds=$(q ec2 get-instance-metadata-defaults --region "$r" --query AccountLevel.HttpTokens) || imds=ERR
    dhmc=$(q ssm get-service-setting --region "$r" --setting-id "$DHMC" --query ServiceSetting.Status) || dhmc=ERR
    v1=$(q ec2 describe-instances --region "$r" \
          --filters Name=metadata-options.http-tokens,Values=optional Name=instance-state-name,Values=running,stopped \
          --query 'length(Reservations[].Instances[])') || v1=ERR
    # IAM Identity Center exists in one Region only; the call is not available in every Region, so a failure counts as 0
    idc=$(q sso-admin list-instances --region "$r" --query 'length(Instances)') || idc=0
    echo "$r $gd ${ebs:-False} ${imds:-None} ${dhmc:-Default} ${v1:-0} ${idc:-0}" > "$T/$r"
  ) &
done
wait

FAIL=0
ok()   { printf '  [PASS]    %s\n' "$1"; }
bad()  { printf '  [TODO]    %s\n' "$1"; FAIL=$((FAIL + 1)); }
info() { printf '  [REVIEW]  %s\n' "$1"; }
# Counts the Regions whose column equals the expected value, lists the others and the Regions where the call failed
tally() { # $1=column $2=expected value
  awk -v c="$1" -v want="$2" '{ if ($c == want) n++; else if ($c == "ERR") err = err " " $1; else miss = miss " " $1 }
                               END { printf "%d|%s|%s", n, miss, err }' "$T"/*
}
region_check() { # $1=column $2=expected value $3=label
  local res cnt miss err
  res=$(tally "$1" "$2"); cnt=${res%%|*}; res=${res#*|}; miss=${res%%|*}; err=${res#*|}
  if [ "$cnt" -eq "$N" ]; then ok "$3: $cnt/$N Regions"
  elif [ -z "$err" ] && [ "$cnt" -eq 0 ]; then bad "$3: 0/$N Regions"
  elif [ -z "$err" ]; then bad "$3: $cnt/$N Regions, missing in:$miss"
  else bad "$3: $cnt/$N Regions${miss:+, missing in:$miss}; could not check:$err"; fi
}

echo
echo "1. IAM Identity Center + root MFA"
USERS=0
if ! SUMMARY=$(q iam get-account-summary --query 'SummaryMap.[AccountMFAEnabled,AccountAccessKeysPresent,Users]'); then
  bad "Could not read the IAM account summary (root MFA and root access keys not checked)"
else
  read -r MFA KEYS USERS <<<"$SUMMARY"
  if [ "${MFA:-0}" = "1" ]; then ok "The root user has MFA enabled"; else bad "The root user has no MFA"; fi
  if [ "${KEYS:-1}" = "0" ]; then ok "The root user has no access keys"; else bad "The root user has access keys; delete them"; fi
fi
IDC=$(awk '{ s += $7 } END { print s + 0 }' "$T"/*)
if [ "$IDC" -gt 0 ]; then ok "IAM Identity Center is enabled"; else bad "IAM Identity Center is not enabled"; fi
ACTIVE=0; KEYERR=0
if ! ULIST=$(q iam list-users --query 'Users[].UserName'); then KEYERR=1; ULIST=""; fi
for u in $ULIST; do
  if k=$(q iam list-access-keys --user-name "$u" --query "length(AccessKeyMetadata[?Status=='Active'])"); then ACTIVE=$((ACTIVE + ${k:-0}))
  else KEYERR=1; fi
done
if [ "$KEYERR" -ne 0 ]; then bad "Could not list IAM users or their access keys (long-term access keys not checked)"
elif [ "$ACTIVE" -eq 0 ]; then ok "IAM users: ${USERS:-0}, no active long-term access keys"
else info "IAM users: ${USERS:-0}, active long-term access keys: $ACTIVE; prefer temporary credentials from IAM roles"; fi

echo
echo "2. AWS Budgets + Cost Anomaly Detection"
B=$(q budgets describe-budgets --account-id "$ACCT" --query 'length(Budgets)')
if [ "${B:-0}" -gt 0 ] 2>/dev/null; then ok "Budgets configured: $B"; else bad "No budget configured"; fi
M=$(q ce get-anomaly-monitors --region us-east-1 --query 'length(AnomalyMonitors)')
S=$(q ce get-anomaly-subscriptions --region us-east-1 --query 'length(AnomalySubscriptions)')
if [ "${M:-0}" -gt 0 ] 2>/dev/null && [ "${S:-0}" -gt 0 ] 2>/dev/null; then ok "Cost Anomaly Detection: monitors $M, alert subscriptions $S"
else bad "Cost Anomaly Detection is incomplete (monitors ${M:-0}, alert subscriptions ${S:-0})"; fi

echo
echo "3. CloudTrail trail + AWS Config"
TRAIL=$(q cloudtrail describe-trails --region "$HOME_REGION" --query 'trailList[?IsMultiRegionTrail].[TrailARN,HomeRegion,LogFileValidationEnabled]' | head -1)
if [ -z "$TRAIL" ]; then bad "No multi-Region trail"
else
  read -r TARN TREG TVAL <<<"$TRAIL"
  LOGGING=$(q cloudtrail get-trail-status --region "$TREG" --name "$TARN" --query IsLogging)
  if [ "$LOGGING" = "True" ]; then ok "Multi-Region trail is logging: ${TARN##*/}"; else bad "Multi-Region trail is not logging: ${TARN##*/}"; fi
  if [ "$TVAL" = "True" ]; then ok "Log file validation is enabled on the trail"; else bad "Log file validation is not enabled on the trail"; fi
fi
REC=$(q configservice describe-configuration-recorder-status --region "$HOME_REGION" --query 'ConfigurationRecordersStatus[0].recording')
if [ "$REC" = "True" ]; then ok "AWS Config is recording ($HOME_REGION)"; else bad "AWS Config is not recording ($HOME_REGION)"; fi

echo
echo "4. GuardDuty"
region_check 2 yes "GuardDuty enabled"

echo
echo "5. Security Hub"
if q securityhub describe-hub --region "$HOME_REGION" --query HubArn >/dev/null; then
  ok "Security Hub CSPM is enabled ($HOME_REGION)"
  STD=$(q securityhub get-enabled-standards --region "$HOME_REGION" --query 'StandardsSubscriptions[].StandardsArn')
  case "$STD" in
    *aws-foundational-security-best-practices*) ok "AWS Foundational Security Best Practices (FSBP) standard is enabled" ;;
    *) bad "AWS Foundational Security Best Practices (FSBP) standard is not enabled" ;;
  esac
else bad "Security Hub CSPM is not enabled ($HOME_REGION)"; fi

echo
echo "6. AWS WAF (public web entry points)"
NA=0; NOWAF=""; WAFERR=""
if ! ALBS=$(q elbv2 describe-load-balancers --region "$HOME_REGION" --query "LoadBalancers[?Scheme=='internet-facing' && Type=='application'].LoadBalancerArn"); then
  bad "Could not list load balancers in $HOME_REGION (web ACL association not checked)"
else
  for a in $ALBS; do
    NA=$((NA + 1))
    if ! w=$(q wafv2 get-web-acl-for-resource --region "$HOME_REGION" --resource-arn "$a" --query WebACL.Name); then WAFERR="$WAFERR ${a##*loadbalancer/app/}"
    elif [ -z "$w" ] || [ "$w" = "None" ]; then NOWAF="$NOWAF ${a##*loadbalancer/app/}"; fi
  done
  if [ -n "$WAFERR" ]; then bad "Could not read the web ACL association of:$WAFERR"; fi
  if [ "$NA" -eq 0 ]; then ok "No internet-facing Application Load Balancer in $HOME_REGION"
  elif [ -n "$NOWAF" ]; then bad "Internet-facing Application Load Balancers without a web ACL:$NOWAF"
  elif [ -z "$WAFERR" ]; then ok "Internet-facing Application Load Balancers: $NA, all associated with a web ACL"; fi
fi
# shellcheck disable=SC2016  # the backticks belong to the JMESPath literal
if ! CF=$(q cloudfront list-distributions --query 'length(DistributionList.Items || `[]`)') ||
   ! CFNO=$(q cloudfront list-distributions --query "DistributionList.Items[?WebACLId==''].Id"); then
  bad "Could not list CloudFront distributions (web ACL association not checked)"
elif [ "${CF:-0}" = "0" ]; then ok "No CloudFront distribution"
elif [ -z "$CFNO" ] || [ "$CFNO" = "None" ]; then ok "CloudFront distributions: $CF, all associated with a web ACL"
else bad "CloudFront distributions: $CF, without a web ACL: ${CFNO//$'\t'/ }"; fi
info "Check other public entry points (API Gateway and others) and load balancers in other Regions separately"

echo
echo "7. Session Manager + IMDSv2"
region_check 5 Customized "Default Host Management Configuration (Session Manager) enabled"
region_check 4 required "IMDSv2 required by default for new instances"
V1=$(awk '$6 != "ERR" { s += $6 } END { print s + 0 }' "$T"/*)
V1ERR=$(awk '$6 == "ERR" { e = e " " $1 } END { print e }' "$T"/*)
if [ -n "$V1ERR" ]; then bad "Could not list instances (existing instances not checked for IMDSv1) in:$V1ERR"
elif [ "$V1" -eq 0 ]; then ok "All existing instances require IMDSv2"
else info "$V1 existing instance(s) still allow IMDSv1; switch them to required after confirming application compatibility"; fi

echo
echo "8. S3 Block Public Access + EBS encryption by default"
BPA=$(q s3control get-public-access-block --account-id "$ACCT" --region "$HOME_REGION" \
      --query 'PublicAccessBlockConfiguration.[BlockPublicAcls,IgnorePublicAcls,BlockPublicPolicy,RestrictPublicBuckets]')
if [ "${BPA//$'\t'/ }" = "True True True True" ]; then ok "All four account-level S3 Block Public Access settings are on"
else bad "Account-level S3 Block Public Access is not fully on"; fi
region_check 3 True "EBS encryption by default enabled"

echo
if [ "$FAIL" -eq 0 ]; then echo "Result: all passed"; else echo "Result: $FAIL item(s) not done or not checked"; fi
exit "$FAIL"
