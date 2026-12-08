# Day-One Security Baseline for a Single AWS Account

[Chinese (Simplified)](README.zh-CN.md)

A sample AWS CloudFormation template that turns on a set of day-one security settings in **one AWS account** with a single stack, plus a read-only script that checks the result.

> **Disclaimer — sample code, not production-ready.** This repository is sample code for demonstration and learning. It is not production-ready and comes without warranty or support. It changes account-level settings and enables billable services. Review the template and the code, adapt them to your requirements, and test in a non-production account before any use. You are responsible for testing, securing and operating whatever you deploy from it.

## What it does

| # | Item | What the template does | Scope |
|---|---|---|---|
| 1 | IAM Identity Center + root user MFA | Not configured by the template. Manual steps; the verification script checks them. | Account |
| 2 | AWS Budgets + AWS Cost Anomaly Detection | Monthly cost budget with e-mail alerts at 80% and 100% of actual cost and 100% of forecasted cost; an immediate anomaly alert above a threshold. | Account |
| 3 | AWS CloudTrail + AWS Config | Multi-Region trail with log file validation, log files encrypted with a customer managed AWS KMS key and written to a protected log bucket; AWS Config recorder and delivery channel. | Trail: all Regions. Config: home Region and `AdditionalRegions` |
| 4 | Amazon GuardDuty | Enables a detector; findings with severity 7 or higher are forwarded to the home Region and sent by e-mail. | Every enabled Region |
| 5 | AWS Security Hub CSPM | Enables Security Hub CSPM and the AWS Foundational Security Best Practices (FSBP) standard. | Home Region and `AdditionalRegions` |
| 6 | AWS WAF | Web ACL with a per-IP rate limit and three AWS managed rule groups (optional PHP rule group); optional association with an Application Load Balancer or API Gateway stage. | Home Region |
| 7 | Session Manager + IMDSv2 | Default Host Management Configuration; account default that requires IMDSv2 for new instances. | Every enabled Region |
| 8 | Amazon S3 Block Public Access + Amazon EBS encryption by default | All four account-level Block Public Access settings; EBS encryption by default. | Account / every enabled Region |

Optional add-ons for accounts that call Amazon Bedrock: GuardDuty AI Protection, and an IAM managed policy that denies the actions `bedrock:InvokeModel` and `bedrock:InvokeModelWithResponseStream` from outside listed source IP ranges or VPC endpoints. It does not restrict other ways of running a model; the actions it does not cover are listed under [Parameters](#parameters).

The **home Region** is the Region of the stack. Deploy one stack per account.

## How it works

- **Native CloudFormation resources** in the home Region: a customer managed AWS KMS key (alias `alias/<stack name>`, automatic rotation on) that encrypts the CloudTrail log files, the alert topic and the function's log group; an Amazon SNS topic with an e-mail subscription; the budget; the log bucket and its bucket policy, and a second bucket that receives the server access logs of the log bucket; the trail, named `<stack name>-trail`; an Amazon EventBridge rule that sends high-severity GuardDuty findings to the topic; the web ACL; an Amazon CloudWatch Logs log group for the function (90 days retention); three IAM roles (Default Host Management Configuration, cross-Region event forwarding, the function) and, when requested, the Bedrock restriction policy.
- **A custom resource** backed by an inline AWS Lambda function (`src/fn.py`, Python 3.13, runs only when the stack is created, updated or deleted). Settings that exist once per account or per Region cannot be declared safely as resources because they may already exist, so the function *ensures* them instead: it enables what is missing and leaves what is already there. In every enabled Region it turns on EBS encryption by default, the IMDSv2 default, GuardDuty and Default Host Management Configuration; in every Region other than the home Region it also creates an EventBridge rule that forwards high-severity GuardDuty findings to the default event bus of the home Region. In the home Region and `AdditionalRegions` it enables AWS Config and Security Hub CSPM with FSBP. Once per account it turns on S3 Block Public Access and creates the Cost Anomaly Detection alert subscription.
- **Alert path**: GuardDuty finding (any Region) → EventBridge rule → default event bus in the home Region → EventBridge rule → SNS topic → e-mail. Cost anomalies are published to the same topic. Budget alerts are e-mailed by AWS Budgets directly.

`day1-security-baseline.yaml` is generated from `src/template.src.yaml` and `src/fn.py` by `python3 src/build.py`. The template is ASCII-only on purpose: CloudFormation replaces non-ASCII characters in templates with `?`.

## Prerequisites

- An IAM principal with administrator permissions in the account.
- AWS CLI v2 (AWS CloudShell works).
- A home Region (where most workloads run) and an e-mail address for alerts (a team distribution list is recommended).
- If the account already has a multi-Region trail, plan to set `CreateCloudTrail=false`. If the account has buckets that must stay publicly readable, plan to set `BlockS3PublicAccess=false`.

## Deploy

Run in the home Region. Only `NotificationEmail` is required.

```bash
aws cloudformation create-stack --stack-name day1-security-baseline \
  --template-body file://day1-security-baseline.yaml --capabilities CAPABILITY_IAM \
  --parameters ParameterKey=NotificationEmail,ParameterValue=security@example.com \
               ParameterKey=MonthlyBudgetUSD,ParameterValue=1000

aws cloudformation wait stack-create-complete --stack-name day1-security-baseline

aws cloudformation describe-stacks --stack-name day1-security-baseline \
  --query 'Stacks[0].[StackStatus,Outputs[].[OutputKey,OutputValue]]' --output json
```

Creation takes two to three minutes. `BaselineWarnings` is `none` when every item completed. `BaselineSummary` lists the result per item (`new` = enabled by this deployment, `existing` = was already enabled, `ok` = setting applied), for example:

```
guardduty: existing=18 new=6; security-hub: new=1; config: new=1; session-manager: existing=4 new=20;
ebs-encryption: ok=24; imdsv2: ok=24; forward-findings: ok=23; s3-block-public: ok=1; cost-anomaly: existing-monitor=1
```

### After deployment

1. Confirm the subscription e-mail (subject `AWS Notification - Subscription Confirmation`). Until it is confirmed, cost anomaly alerts and GuardDuty alerts are not delivered. Budget alerts need no confirmation.
2. Enable MFA for the root user and make sure the root user has no access keys.
3. Enable IAM Identity Center and sign in through it; use IAM roles for workloads and retire long-term access keys of IAM users. See [Limitations](#limitations) for accounts that are members of someone else's organization.
4. AWS WAF starts in `Count` mode: the rate limit and the IP reputation, core and PHP rule groups only count matching requests, while the known bad inputs rule group blocks from the start. Associate the web ACL with your entry point (`WafResourceArn` for an Application Load Balancer or API Gateway stage; for Amazon CloudFront select the web ACL in the distribution settings, its ARN is the `WebAclArn` output), review the matches, then update the stack with `WafMode=Block`.
5. The IMDSv2 default applies to new instances only. The verification script reports how many existing instances still allow IMDSv1.

## Verify

```bash
bash verify-baseline.sh ap-southeast-1      # argument: the home Region
```

The script only reads configuration. It prints `[PASS]`, `[TODO]` or `[REVIEW]` per check; the exit code is the number of `[TODO]` items. A check whose AWS CLI call fails (for example for lack of permission) is reported as `[TODO]` with the Regions or the call that could not be checked; it is never counted as passed.

## Parameters

| Parameter | Default | Description |
|---|---|---|
| `NotificationEmail` | (required) | Receives budget alerts, cost anomaly alerts and high-severity GuardDuty findings. |
| `MonthlyBudgetUSD` | `1000` | Monthly cost budget. Minimum 1. |
| `AnomalyThresholdUSD` | `100` | A cost anomaly with at least this total impact triggers an immediate alert. Minimum 1. |
| `CreateCloudTrail` | `true` | Creates a multi-Region trail. Choose `false` if the account already has one. |
| `LogRetentionDays` | `365` | Retention of CloudTrail and AWS Config logs in the log bucket. Minimum 90. |
| `AdditionalRegions` | empty | Other Regions where AWS Config and Security Hub are also enabled, comma-separated. |
| `BlockS3PublicAccess` | `true` | Turns on account-level S3 Block Public Access. |
| `WafScope` | `REGIONAL` | `REGIONAL` (Application Load Balancer, API Gateway), `CLOUDFRONT` (the stack must then be deployed in us-east-1) or `NONE` (no web ACL). |
| `WafMode` | `Count` | `Count` counts matching requests without blocking; `Block` enforces the rules. `AWSManagedRulesKnownBadInputsRuleSet` blocks in both modes. |
| `WafRateLimit` | `2000` | Maximum requests from one IP address in 5 minutes. Minimum 100. |
| `WafPhpRules` | `false` | Adds `AWSManagedRulesPHPRuleSet`. |
| `WafResourceArn` | empty | With scope `REGIONAL`, the ARN of the Application Load Balancer or API Gateway stage to associate. |
| `EnableGuardDutyAiProtection` | `false` | Turns on GuardDuty AI Protection in every Region where it is offered. |
| `BedrockAllowedCidrs` | empty | Public egress IP ranges allowed to invoke Bedrock models, comma-separated. |
| `BedrockAllowedVpcEndpoints` | empty | VPC endpoint IDs allowed to invoke Bedrock models, comma-separated. |
| `BedrockAttachRoles` | empty | Names of IAM roles the restriction policy is attached to, comma-separated. |
| `BedrockAttachGroups` | empty | Names of IAM groups the restriction policy is attached to, comma-separated. It then applies to the IAM users in those groups. |
| `ReapplyToken` | `1` | Change to any new value in a stack update to run the checks again in every Region. |

The web ACL contains: a per-IP rate-based rule, `AWSManagedRulesAmazonIpReputationList`, `AWSManagedRulesKnownBadInputsRuleSet`, `AWSManagedRulesCommonRuleSet` and, optionally, `AWSManagedRulesPHPRuleSet`.

The Bedrock restriction policy is created when `BedrockAllowedCidrs` or `BedrockAllowedVpcEndpoints` is not empty. It denies exactly two actions, `bedrock:InvokeModel` and `bedrock:InvokeModelWithResponseStream` (written as `bedrock:InvokeModel*` in the policy), unless the request comes from a listed IP range or VPC endpoint. These two actions authorize the `InvokeModel` and `Converse` API operations and their streaming forms. Calls made by an AWS service on your behalf are not restricted. It only affects the roles it is attached to and the IAM users in the groups it is attached to. The template does not attach the policy to IAM users directly; put the users that call Bedrock into a group.

The policy does **not** deny the other actions that run a model or start inference. In the Service Authorization Reference these include:

| Feature | Actions that are not denied |
|---|---|
| Batch inference | `bedrock:CreateModelInvocationJob` |
| Amazon Bedrock Agents | `bedrock:InvokeAgent`, `bedrock:InvokeInlineAgent` |
| Amazon Bedrock Flows | `bedrock:InvokeFlow`, `bedrock:StartFlowExecution` |
| Amazon Bedrock Knowledge Bases | `bedrock:RetrieveAndGenerate`, `bedrock:Rerank` |
| Amazon Bedrock Data Automation | `bedrock:InvokeDataAutomation`, `bedrock:InvokeDataAutomationAsync` |
| Evaluation and customization jobs | `bedrock:CreateEvaluationJob`, `bedrock:CreateModelCustomizationJob` |
| The separate `bedrock-mantle` service | `bedrock-mantle:CreateInference` |

The list is not exhaustive, and new actions are added over time. Do not treat this policy as the only control: grant the identities that call Bedrock only the actions they need, so that the actions above are not allowed in the first place, or add your own deny statements for them.

Stack outputs: `BaselineSummary`, `BaselineWarnings`, `RegionsCovered`, `AlertTopicArn`, `LogBucketName`, `AccessLogBucketName`, `KmsKeyArn`, and, when applicable, `WebAclArn` and `BedrockPolicyArn`.

## Effect on existing settings

| Item | Behavior |
|---|---|
| GuardDuty | Regions that already have a detector are left alone; a suspended detector is re-enabled. |
| AWS Config | A recorder that is recording is left alone; a stopped recorder is started. |
| Security Hub | Already enabled Regions are left alone; FSBP is enabled if it is not. |
| Cost Anomaly Detection | An existing AWS-services monitor is reused; only the alert subscription is added. |
| Default Host Management Configuration | Regions where you already configured your own role keep it. It applies to instances with SSM Agent 3.2.582.0 or later that use IMDSv2. Such instances become managed nodes without an instance profile: principals in the account that hold Session Manager or Run Command permissions (for example `ssm:StartSession`, `ssm:SendCommand`) can then open sessions on them and run commands on them. Review who holds these permissions. |
| CloudTrail | With `CreateCloudTrail=true` a new trail is created. A second multi-Region trail records management events twice and is charged. |
| S3 Block Public Access | Once on, no bucket or object in the account can be public, including buckets that were public before. |
| EBS encryption by default | Applies to volumes created afterwards, with the AWS managed key `aws/ebs`. Existing volumes are unchanged. |
| IMDSv2 | Applies to instances launched afterwards that do not set metadata options explicitly. |
| AWS WAF | Starts in `Count` mode. A web ACL is charged even when it is not associated. |

## Update

`update-stack` needs every parameter you ever set: pass `UsePreviousValue=true` for the ones you keep, otherwise they fall back to the default. Example that switches AWS WAF to blocking:

```bash
aws cloudformation update-stack --stack-name day1-security-baseline \
  --use-previous-template --capabilities CAPABILITY_IAM \
  --parameters ParameterKey=NotificationEmail,UsePreviousValue=true \
               ParameterKey=MonthlyBudgetUSD,UsePreviousValue=true \
               ParameterKey=WafMode,ParameterValue=Block

aws cloudformation wait stack-update-complete --stack-name day1-security-baseline
```

A failed update rolls the stack back to its previous state.

## Delete

```bash
aws cloudformation delete-stack --stack-name day1-security-baseline
aws cloudformation wait stack-delete-complete --stack-name day1-security-baseline
```

Deleting the stack does **not** turn the security services and account settings off.

| Removed with the stack | Stays after deletion |
|---|---|
| Alert topic and e-mail subscription, budget, cost anomaly alert subscription (and the anomaly monitor, if this stack created it), trail, web ACL and its association, GuardDuty alert rule and the forwarding rules in other Regions, Bedrock restriction policy, Default Host Management Configuration (reset to not configured), the key alias, the function's log group, the IAM roles and the Lambda function | GuardDuty detectors, AWS Config recorders, Security Hub, account-level S3 Block Public Access, EBS encryption by default, the IMDSv2 default, the log bucket and its logs, the access log bucket, the bucket policies of both buckets, the KMS key, GuardDuty AI Protection (when the stack turned it on), and the service-linked roles that were created when the services were enabled (`AWSServiceRoleForConfig`, `AWSServiceRoleForSecurityHub` and the GuardDuty service-linked roles) |

Deleting the trail produces a low-severity GuardDuty finding `Stealth:IAMUser/CloudTrailLoggingDisabled`; that is expected.

The KMS key is kept on purpose: the CloudTrail log files in the retained log bucket are encrypted with it and cannot be read without it. The key is charged until it is deleted, and a stack created later gets a new key. Note the `KmsKeyArn`, `LogBucketName` and `AccessLogBucketName` outputs before deleting the stack. When the logs are no longer needed, empty both buckets (all object versions) and delete them, then schedule the key for deletion:

```bash
aws kms schedule-key-deletion --key-id <key ID or KmsKeyArn> --pending-window-in-days 7
```

To turn retained settings off, run per Region:

```bash
# Security Hub. Its AWS Config rules are removed by the service in the background over several minutes;
# do not delete the Security Hub service-linked role before they are gone.
aws securityhub disable-security-hub --region <region>

# AWS Config
aws configservice stop-configuration-recorder --region <region> --configuration-recorder-name default
aws configservice delete-delivery-channel --region <region> --delivery-channel-name default
aws configservice delete-configuration-recorder --region <region> --configuration-recorder-name default

# GuardDuty AI Protection only (keeps the detector)
aws guardduty update-detector --region <region> --detector-id <detector-id> --features Name=AI_PROTECTION,Status=DISABLED

# GuardDuty
aws guardduty delete-detector --region <region> --detector-id <detector-id>

# EBS encryption by default and the IMDSv2 default
aws ec2 disable-ebs-encryption-by-default --region <region>
aws ec2 modify-instance-metadata-defaults --region <region> --http-tokens no-preference
```

Service-linked roles are global. Delete them only after the service is off in every Region (for Security Hub: after its AWS Config rules are gone):

```bash
aws iam delete-service-linked-role --role-name AWSServiceRoleForSecurityHub
aws iam delete-service-linked-role --role-name AWSServiceRoleForConfig
```

## Cost

| Item | Charging |
|---|---|
| AWS Budgets, Cost Anomaly Detection | No separate charge for this usage |
| CloudTrail | The first copy of management events in each Region is free; log storage is charged by Amazon S3 |
| Amazon S3 | Storage and requests for the log bucket and for its server access logs in the access log bucket |
| AWS Config | Charged per configuration item recorded |
| GuardDuty | 30-day trial per Region, then charged by the volume of events and logs analyzed |
| Security Hub CSPM | 30-day trial, then charged per security check |
| AWS WAF | Charged per web ACL, per rule and per request, also when not associated |
| Session Manager, IMDSv2, S3 Block Public Access, EBS encryption by default | No separate charge |
| GuardDuty AI Protection | 30-day trial, then usage-based |
| AWS KMS | One customer managed key: a monthly charge plus requests. The key stays after stack deletion and is charged until its deletion is scheduled |
| Lambda, EventBridge, SNS, CloudWatch Logs | Negligible: the function runs only on stack operations |

See the pricing page of each service for current prices.

## Limitations

- **Single account.** The template does not use AWS Organizations, AWS Control Tower or StackSets and does not configure anything across accounts. Inside the one account it covers every enabled Region through the custom resource.
- **IAM Identity Center and root user MFA are manual.** IAM Identity Center for AWS account access has to be enabled from the management account of the organization, or administered by a delegated administrator account. If your account is a member of an organization you do not manage (for example when a reseller pays for the account), agree with the owner of the management account first.
- **Opt-in Regions** that are not enabled are not touched. After enabling a Region, update the stack with a new `ReapplyToken`.
- **AWS China Regions and AWS GovCloud (US)** were not tested.
- **Not exercised in a real deployment**: a Bedrock call by an IAM user in an attached group (the test account has no IAM users; the attachment to the group was checked, and the same policy document was tested with a role), a request actually blocked by the web ACL (the rule configuration was read back, no malicious request was sent), deployment in a brand-new account where Cost Explorer has never been opened, and creating the stack from the console. `aws guardduty delete-detector` was issued but denied by an organization policy in the test account. Delivery of a real cost anomaly alert through the encrypted topic was not observed; the service reported the subscription as confirmed.
- **AWS WAF logging is not configured.** The web ACL keeps sampled requests for three hours. To keep full request logs, for example while you review `Count` matches before switching to `Block`, add a logging configuration to the web ACL; the name of the log destination has to start with `aws-waf-logs-`. See [Logging AWS WAF protection pack (web ACL) traffic](https://docs.aws.amazon.com/waf/latest/developerguide/logging.html).
- A problem in a Region other than the home Region (for example an organization policy that denies an action there) does not fail the stack; it is reported in `BaselineWarnings`.

## Troubleshooting

| Symptom | Action |
|---|---|
| Creation fails with `With web ACL scope CLOUDFRONT the stack must be deployed in us-east-1` | Delete the stack; use `REGIONAL` or `NONE`, or deploy in us-east-1. |
| Creation fails with `AdditionalRegions not enabled in this account` | Delete the stack, correct the list, create again. |
| Creation fails with `Failed: <region>/<item>/<error code>` | That item could not be applied in the home Region, typically missing permissions or an organization policy. Fix, delete the stack, create again. |
| `BaselineWarnings` is not `none` | The listed Region/item/error code did not complete; the rest did. Fix the cause and update the stack with a new `ReapplyToken`. |
| No cost anomaly or GuardDuty e-mails | The e-mail subscription is not confirmed yet. |
| A stack with the same name cannot be created after a failure | The failed stack is in `ROLLBACK_COMPLETE`; delete it first. |

## Testing

- `python3 test/dryrun.py <real|fresh> <Create|Delete> <home-region> [additional-regions] [true]` runs the Lambda code locally (the optional last argument turns on the GuardDuty AI Protection step). Every mutating call is validated against the API model and intercepted, so nothing is changed; `fresh` simulates an account where nothing is enabled yet.
- `python3 test/policies.py` renders every identity, trust, bucket, topic and key policy in the template and runs IAM Access Analyzer `ValidatePolicy` on it (needs `cfn-lint` for its YAML loader).
- `python3 test/simulate.py` checks the three shapes of the Bedrock restriction policy with the IAM policy simulator.

A deployment test on 2026-11-20 (home Region ap-southeast-1, 24 enabled Regions) covered stack creation, three updates, a failed update that rolled back, and deletion; GuardDuty in Regions with and without an existing detector; alerts for sample findings from the home Region and from another Region; the AWS WAF mode switch; and the Bedrock policy denying and allowing a real model invocation.

Version 1.1 of the template was deployed again on 2026-11-22 in the same setup: creation, two updates and deletion. Checked: the trail logs with the key and its log files are SSE-KMS encrypted with it; the topic is encrypted and alerts for sample findings from the home Region and from another Region still arrive; the Cost Anomaly Detection subscription is confirmed; the function writes to its encrypted log group; the web ACL was associated with an internal Application Load Balancer through `WafResourceArn`; an instance launched in a private subnet without an instance profile and without a public IP address came up requiring IMDSv2 (an IMDSv1 request was answered with 401), with an encrypted root volume, registered with Systems Manager through the role created by the template and ran a command; deletion removed the forwarding rules, reset the service setting, removed the alert subscription and kept the key and the log bucket.

Version 1.2 replaces the parameter `BedrockAttachUsers` with `BedrockAttachGroups`. It was deployed on 2026-11-22 in the same setup with `CreateCloudTrail=false`, `EnableGuardDutyAiProtection=true`, one allowed IP range and one IAM group: creation, two updates (group removed; group added again together with a second IP range) and deletion. Checked: the policy was attached to the group after creation, detached and attached again by the updates, and detached by the deletion; GuardDuty AI Protection went from disabled to enabled in 18 Regions and was already enabled in 6; no trail was created; the verification script reported items 2 to 5, 7 and 8 as passed.

Version 1.3 adds server access logging for the log bucket (a second bucket, output `AccessLogBucketName`), makes `AWSManagedRulesKnownBadInputsRuleSet` block in both modes, and keeps the bucket policies of both buckets when the stack is deleted. It was deployed on 2026-11-23 in the same setup with `CreateCloudTrail=false`: creation, one update (`WafMode=Block` with the PHP rule group) and deletion. Checked: logging of the log bucket points to the access log bucket, and the first access log objects arrived about 40 minutes after the first requests, encrypted with SSE-S3; in `Count` mode the known bad inputs rule group enforces while the other rules count, in `Block` mode all rules enforce (read back from the web ACL configuration; no malicious request was sent); after deletion both buckets and both bucket policies were still in place and logging was still configured.

Version 1.4 (this version) changes how the function handles its requests. The function now takes the names of the resources it works on (alert topic, log bucket, roles, account, home Region) from its own configuration instead of the request, and it acts only on a request that carries the ID of its own stack while that stack has an operation in progress. It sends the result to CloudFormation itself, without logging the response URL, and returns only the error type and code as the failure reason; the full error stays in the function log. The key policy statement for EventBridge now carries an `aws:SourceAccount` condition, the function's environment variables are encrypted with the KMS key, and the verification script no longer counts a check as passed when it could not read the configuration. It was deployed on 2026-12-08 in a test account with `us-west-2` as the home Region and `CreateCloudTrail=false`: creation, one update (`AdditionalRegions`, `AnomalyThresholdUSD`, `WafMode=Block`), one update that failed on an unknown Region and rolled back, and deletion. Checked: the function's log contains no response URL; requests sent to the function directly were rejected without any change when no stack operation was in progress, when they named another topic and when they carried another stack ID; alerts for sample findings from the home Region and from another Region arrived through the encrypted topic; the failed update showed the reason in the stack events; deletion removed the forwarding rules, reset the service setting and removed the alert subscription.

## Security

Security is a shared responsibility between AWS and you; see the [AWS Shared Responsibility Model](https://aws.amazon.com/compliance/shared-responsibility-model/). This sample turns on a starting set of controls in one account. Reviewing the findings and alerts, access management, and the security of your workloads remain your responsibility.

- The Lambda function has no network listener and is invoked only by CloudFormation during stack operations. It ignores the resource names in a request: the alert topic, log bucket, role names, account and home Region come from its own configuration, a request must carry the ID of the function's own stack, and that stack must have an operation in progress (`cloudformation:DescribeStacks` on the own stack). A request with other values is rejected before any change is made. A principal that is allowed to invoke the function directly can therefore do no more than repeat what the stack already does, and only during a stack operation. Its role has one inline policy with explicit actions and no AWS managed policy. `Resource: "*"` is used only for the account-level and enablement actions that do not support resource-level permissions and for four read-only list calls (`config:DescribeConfigurationRecorders`, `config:DescribeConfigurationRecorderStatus`, `ce:GetAnomalyMonitors`, `ce:GetAnomalySubscriptions`). Everything else is scoped: GuardDuty detectors of the account, the Security Hub hub, AWS Config recorders, the one Systems Manager service setting, Cost Anomaly Detection monitors and subscriptions, the forwarding rule name, the function's own stack (`cloudformation:DescribeStacks`), `kms:Decrypt` on the KMS key for the function's environment variables, service-linked role creation under `aws-service-role/` for four named services, `iam:PassRole` for three role ARNs, and the function's own log group.
- The trust policies of the three roles allow only their service principal (`lambda.amazonaws.com`, `events.amazonaws.com`, `ssm.amazonaws.com`) and carry an `aws:SourceAccount` condition.
- The KMS key has automatic rotation on. Its key policy lets the account administer it through IAM, CloudTrail use it only for this stack's trail (`aws:SourceArn` plus the CloudTrail encryption context), Cost Anomaly Detection only on behalf of this account (`aws:SourceAccount`) and CloudWatch Logs only for log groups whose name starts with the stack name. EventBridge can use it only on behalf of this account (`aws:SourceAccount`).
- The log bucket blocks public access, enforces TLS, is versioned and encrypted. Its bucket policy grants write access to two services only: CloudTrail for this stack's trail (`aws:SourceArn`) and AWS Config of the same account (`aws:SourceAccount`). The policy has no explicit deny for other writers, so IAM principals of the account whose own policies allow `s3:PutObject` or `s3:DeleteObject` on the bucket can still add or delete objects; restrict those permissions in your IAM policies. Versioning keeps earlier object versions, and CloudTrail log file validation shows whether a log file was changed or deleted. CloudTrail log files in it are encrypted with the KMS key. The bucket and its bucket policy are retained when the stack is deleted, so the TLS-only rule keeps applying.
- Server access logging is on for the log bucket. The access logs go to a second bucket with the same protections (no public access, TLS only, versioned, encrypted with SSE-S3, retained together with its bucket policy); only the Amazon S3 logging service acting for this account can write to it (`aws:SourceAccount`). That bucket is the end of the logging chain and has no access logging of its own.
- In the web ACL, `AWSManagedRulesKnownBadInputsRuleSet` always blocks; the other rules follow `WafMode`.
- The alert topic is encrypted with the KMS key and accepts messages only from EventBridge and Cost Anomaly Detection of the same account. Alert e-mails contain finding type, severity, account ID, Region, time, title and finding ID.
- The function's log group is encrypted with the KMS key and keeps logs for 90 days. The function logs the request type, the names of the resource properties, the result summary and error messages; it does not log the response URL. The failure reason shown in the stack events contains the error type and code only. The function's environment variables hold resource names, no secrets, and are encrypted with the KMS key.
- The role of the function can turn the services it enables off again, because deleting the stack has to undo the forwarding rules, the service setting and the alert subscription. The function runs only during stack operations; restrict `lambda:InvokeFunction` and `iam:PassRole` for this function and role in your IAM policies.
- AWS Config recorders that already exist are left unchanged, including what they record; the template does not check their settings. The verification script reports Regions where the recorder is off.
- Default Host Management Configuration makes instances reachable through Session Manager but does not turn on session logging. Set session logging in the Session Manager preferences if you need a record of sessions.
- The log buckets do not use S3 Object Lock. Versioning keeps earlier versions, but a principal with `s3:DeleteObjectVersion` can remove them. If you need write-once storage, turn on Object Lock or replicate the logs to a separate log archive account.
- No credentials, account IDs or endpoints are stored in the repository.

See [CONTRIBUTING](CONTRIBUTING.md#security-issue-notifications) for how to report a security issue.

## License

This library is licensed under the MIT-0 License. See the [LICENSE](LICENSE) file.
