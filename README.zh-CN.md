# 单账号第一天安全基线

[English](README.md)

一个示例 AWS CloudFormation 模板：在**单个 AWS 账号**内用一个堆栈开启一组第一天应具备的安全配置，并附带一个只读脚本用于检查结果。

> **声明：示例代码，非生产可用。** 本仓库为演示与学习用途的示例代码，不是生产可用的软件，不提供任何担保或支持。它会修改账号级设置并开启计费的服务。使用前请审阅模板与代码，按自身要求调整，并先在非生产账号中测试。部署后的测试、安全与运维由使用者自行负责。

## 功能

| 序号 | 项目 | 模板执行的内容 | 生效范围 |
|---|---|---|---|
| 1 | IAM Identity Center、root 用户 MFA | 不由模板配置，需手工完成，由验证脚本检查 | 账号 |
| 2 | AWS Budgets、AWS Cost Anomaly Detection | 创建月度费用预算，实际费用达到 80%、100% 及预测费用达到 100% 时发送邮件；费用异常达到阈值时立即告警 | 账号 |
| 3 | AWS CloudTrail、AWS Config | 创建多区域跟踪并启用日志文件完整性验证，日志文件以客户托管的 AWS KMS 密钥加密后写入受保护的存储桶；创建 AWS Config 记录器与传输通道 | 跟踪覆盖全部区域；Config 在主区域及 `AdditionalRegions` |
| 4 | Amazon GuardDuty | 开启检测器；严重级别 7 及以上的发现转发至主区域并发送邮件 | 全部已启用区域 |
| 5 | AWS Security Hub CSPM | 开启 Security Hub CSPM 及 AWS 基础安全最佳实践（FSBP）标准 | 主区域及 `AdditionalRegions` |
| 6 | AWS WAF | 创建 Web ACL，包含单 IP 速率限制与三个 AWS 托管规则组（可选 PHP 规则组）；可关联 Application Load Balancer 或 API Gateway 阶段 | 主区域 |
| 7 | Session Manager、IMDSv2 | 开启默认主机管理配置；账号默认要求新实例使用 IMDSv2 | 全部已启用区域 |
| 8 | Amazon S3 阻止公开访问、Amazon EBS 默认加密 | 开启账号级阻止公开访问的全部四项设置；开启 EBS 默认加密 | 账号；全部已启用区域 |

使用 Amazon Bedrock 的账号可选两项加项：GuardDuty AI Protection，以及一个 IAM 托管策略，拒绝来源不在指定出口 IP 段与 VPC 终端节点内的 `bedrock:InvokeModel` 与 `bedrock:InvokeModelWithResponseStream` 两个操作。其他运行模型的方式不受该策略限制，未覆盖的操作见[参数](#参数)一节。

**主区域**指堆栈所在的区域。每个账号部署一个堆栈。

## 工作方式

- **CloudFormation 原生资源**（位于主区域）：一个客户托管的 AWS KMS 密钥（别名 `alias/<堆栈名>`，开启自动轮换），用于加密 CloudTrail 日志文件、告警主题和函数的日志组；带邮件订阅的 Amazon SNS 主题；预算；日志存储桶及其存储桶策略，以及接收日志存储桶服务器访问日志的第二个存储桶；名为 `<堆栈名>-trail` 的跟踪；将 GuardDuty 高危发现发送到主题的 Amazon EventBridge 规则；Web ACL；函数使用的 Amazon CloudWatch Logs 日志组（保留 90 天）；三个 IAM 角色（默认主机管理配置、跨区域事件转发、函数）；以及按需创建的 Bedrock 限制策略。
- **自定义资源**：由内联的 AWS Lambda 函数实现（`src/fn.py`，Python 3.13，仅在堆栈创建、更新、删除时运行）。每个账号或每个区域只能存在一份的设置可能已经存在，不适合直接声明为资源，因此由函数负责“确保开启”：缺少的开启，已有的保留。函数在全部已启用区域开启 EBS 默认加密、IMDSv2 默认值、GuardDuty 与默认主机管理配置，并在主区域以外的每个区域创建一条 EventBridge 规则，把 GuardDuty 高危发现转发到主区域的默认事件总线；在主区域及 `AdditionalRegions` 开启 AWS Config 与 Security Hub CSPM（FSBP）；在账号范围开启 S3 阻止公开访问，并创建 Cost Anomaly Detection 的告警订阅。
- **告警路径**：GuardDuty 发现（任意区域）→ EventBridge 规则 → 主区域默认事件总线 → EventBridge 规则 → SNS 主题 → 邮件。费用异常发布到同一主题。预算告警由 AWS Budgets 直接发送邮件。

`day1-security-baseline.yaml` 由 `python3 src/build.py` 根据 `src/template.src.yaml` 与 `src/fn.py` 生成。模板刻意只使用 ASCII 字符：CloudFormation 会把模板中的非 ASCII 字符替换为 `?`。

## 前提条件

- 具备账号管理员权限的 IAM 身份。
- AWS CLI v2（可使用 AWS CloudShell）。
- 已确定主区域（主要业务所在区域）和接收告警的邮箱（建议使用团队邮件组）。
- 账号已有多区域跟踪时，设置 `CreateCloudTrail=false`；账号内有必须保持公开读取的存储桶时，设置 `BlockS3PublicAccess=false`。

## 部署

在主区域执行。只有 `NotificationEmail` 为必填。

```bash
aws cloudformation create-stack --stack-name day1-security-baseline \
  --template-body file://day1-security-baseline.yaml --capabilities CAPABILITY_IAM \
  --parameters ParameterKey=NotificationEmail,ParameterValue=security@example.com \
               ParameterKey=MonthlyBudgetUSD,ParameterValue=1000

aws cloudformation wait stack-create-complete --stack-name day1-security-baseline

aws cloudformation describe-stacks --stack-name day1-security-baseline \
  --query 'Stacks[0].[StackStatus,Outputs[].[OutputKey,OutputValue]]' --output json
```

创建约需 2 至 3 分钟。`BaselineWarnings` 为 `none` 表示全部项目执行完成。`BaselineSummary` 列出各项目的执行结果（`new` 为本次开启，`existing` 为此前已开启，`ok` 为设置已生效），示例：

```
guardduty: existing=18 new=6; security-hub: new=1; config: new=1; session-manager: existing=4 new=20;
ebs-encryption: ok=24; imdsv2: ok=24; forward-findings: ok=23; s3-block-public: ok=1; cost-anomaly: existing-monitor=1
```

### 部署后操作

1. 确认订阅邮件（主题为 `AWS Notification - Subscription Confirmation`）。确认之前，费用异常告警与 GuardDuty 告警不会送达。预算告警不需要确认。
2. 为 root 用户启用 MFA，并确认 root 用户没有访问密钥。
3. 启用 IAM Identity Center 并通过它登录；工作负载使用 IAM 角色，停用 IAM 用户的长期访问密钥。账号属于他人管理的组织时，见[限制](#限制)。
4. AWS WAF 初始为 `Count` 模式：速率限制规则与 IP 信誉、核心、PHP 规则组只计数不拦截，已知恶意输入规则组从一开始即拦截。将 Web ACL 关联到入口（Application Load Balancer 或 API Gateway 阶段通过 `WafResourceArn` 关联；Amazon CloudFront 在分配设置中选择该 Web ACL，其 ARN 见输出 `WebAclArn`），查看匹配情况后，以 `WafMode=Block` 更新堆栈。
5. IMDSv2 默认值只对新实例生效。验证脚本会报告仍允许 IMDSv1 的现有实例数量。

## 验证

```bash
bash verify-baseline.sh ap-southeast-1      # 参数为主区域
```

脚本只读取配置。每项检查输出 `[PASS]`、`[TODO]` 或 `[REVIEW]`；退出码为 `[TODO]` 的项数。某项检查的 AWS CLI 调用失败时（例如缺少权限），该项输出 `[TODO]` 并列出未能检查的区域或调用，不会计为通过。脚本输出为英文。

## 参数

| 参数 | 默认值 | 说明 |
|---|---|---|
| `NotificationEmail` | 必填 | 接收预算告警、费用异常告警和 GuardDuty 高危发现 |
| `MonthlyBudgetUSD` | `1000` | 月度费用预算，最小 1 |
| `AnomalyThresholdUSD` | `100` | 费用异常的影响金额达到该值时立即告警，最小 1 |
| `CreateCloudTrail` | `true` | 创建多区域跟踪。账号已有多区域跟踪时选 `false` |
| `LogRetentionDays` | `365` | CloudTrail 与 AWS Config 日志在日志存储桶中的保留天数，最小 90 |
| `AdditionalRegions` | 空 | 还需开启 AWS Config 与 Security Hub 的其他区域，逗号分隔 |
| `BlockS3PublicAccess` | `true` | 开启账号级 S3 阻止公开访问 |
| `WafScope` | `REGIONAL` | `REGIONAL`（Application Load Balancer、API Gateway）、`CLOUDFRONT`（此时堆栈必须部署在 us-east-1）或 `NONE`（不创建 Web ACL） |
| `WafMode` | `Count` | `Count` 只计数不拦截；`Block` 按规则拦截。`AWSManagedRulesKnownBadInputsRuleSet` 在两种模式下均拦截 |
| `WafRateLimit` | `2000` | 同一 IP 在 5 分钟内的请求数上限，最小 100 |
| `WafPhpRules` | `false` | 加入 `AWSManagedRulesPHPRuleSet` |
| `WafResourceArn` | 空 | 类型为 `REGIONAL` 时，要关联的 Application Load Balancer 或 API Gateway 阶段的 ARN |
| `EnableGuardDutyAiProtection` | `false` | 在提供该功能的全部区域开启 GuardDuty AI Protection |
| `BedrockAllowedCidrs` | 空 | 允许调用 Bedrock 模型的出口公网 IP 段，逗号分隔 |
| `BedrockAllowedVpcEndpoints` | 空 | 允许调用 Bedrock 模型的 VPC 终端节点 ID，逗号分隔 |
| `BedrockAttachRoles` | 空 | 附加限制策略的 IAM 角色名称，逗号分隔 |
| `BedrockAttachGroups` | 空 | 附加限制策略的 IAM 用户组名称，逗号分隔；策略对组内的 IAM 用户生效 |
| `ReapplyToken` | `1` | 更新堆栈时改为任意新值，在全部区域重新执行一次检查 |

Web ACL 包含：单 IP 速率规则、`AWSManagedRulesAmazonIpReputationList`、`AWSManagedRulesKnownBadInputsRuleSet`、`AWSManagedRulesCommonRuleSet`，以及可选的 `AWSManagedRulesPHPRuleSet`。

`BedrockAllowedCidrs` 或 `BedrockAllowedVpcEndpoints` 不为空时创建 Bedrock 限制策略。策略只拒绝两个操作：`bedrock:InvokeModel` 与 `bedrock:InvokeModelWithResponseStream`（策略中写作 `bedrock:InvokeModel*`），条件是请求来源不在所列 IP 段或 VPC 终端节点内。`InvokeModel`、`Converse` 两个 API 及其流式形式由这两个操作授权。AWS 服务代为发起的调用不受限制。策略只对其附加到的角色、以及所附加用户组内的 IAM 用户生效。模板不把策略直接附加到 IAM 用户；请把调用 Bedrock 的用户放入用户组。

该策略**不**拒绝其他运行模型或发起推理的操作。Service Authorization Reference 中这类操作包括：

| 功能 | 未被拒绝的操作 |
|---|---|
| 批量推理 | `bedrock:CreateModelInvocationJob` |
| Amazon Bedrock Agents | `bedrock:InvokeAgent`、`bedrock:InvokeInlineAgent` |
| Amazon Bedrock Flows | `bedrock:InvokeFlow`、`bedrock:StartFlowExecution` |
| Amazon Bedrock 知识库 | `bedrock:RetrieveAndGenerate`、`bedrock:Rerank` |
| Amazon Bedrock Data Automation | `bedrock:InvokeDataAutomation`、`bedrock:InvokeDataAutomationAsync` |
| 评估与定制任务 | `bedrock:CreateEvaluationJob`、`bedrock:CreateModelCustomizationJob` |
| 独立的 `bedrock-mantle` 服务 | `bedrock-mantle:CreateInference` |

以上并非完整清单，新的操作会不断增加。不要把该策略当作唯一的控制手段：只给调用 Bedrock 的身份授予其需要的操作，使上述操作本来就不被允许，或为它们另行添加拒绝语句。

堆栈输出：`BaselineSummary`、`BaselineWarnings`、`RegionsCovered`、`AlertTopicArn`、`LogBucketName`、`AccessLogBucketName`、`KmsKeyArn`，以及适用时的 `WebAclArn`、`BedrockPolicyArn`。

## 对现有配置的处理

| 项目 | 处理方式 |
|---|---|
| GuardDuty | 已有检测器的区域保持不变；处于暂停状态的检测器重新启用 |
| AWS Config | 正在记录的记录器保持不变；处于停止状态的记录器重新启动 |
| Security Hub | 已开启的区域保持不变；未启用 FSBP 时启用 |
| Cost Anomaly Detection | 沿用已有的 AWS 服务维度监控，只新增告警订阅 |
| 默认主机管理配置 | 已自行配置角色的区域保持原有配置。对 SSM Agent 版本不低于 3.2.582.0 且使用 IMDSv2 的实例生效。这些实例无需实例配置文件即成为托管节点：账号内拥有 Session Manager 或 Run Command 权限（例如 `ssm:StartSession`、`ssm:SendCommand`）的身份可以在这些实例上开启会话、执行命令，请核对哪些身份拥有这些权限 |
| CloudTrail | `CreateCloudTrail=true` 时新建一条跟踪。第二条多区域跟踪会重复记录管理事件并计费 |
| S3 阻止公开访问 | 开启后账号内的存储桶和对象均不可公开，包括此前已公开的存储桶 |
| EBS 默认加密 | 对此后创建的卷生效，使用 AWS 托管密钥 `aws/ebs`。现有卷不变 |
| IMDSv2 | 对此后启动且未显式指定元数据选项的实例生效 |
| AWS WAF | 初始为 `Count` 模式。Web ACL 未关联资源时同样计费 |

## 更新

`update-stack` 需要列出全部设置过的参数：保持不变的写 `UsePreviousValue=true`，未列出的会恢复为默认值。以下示例将 AWS WAF 改为拦截：

```bash
aws cloudformation update-stack --stack-name day1-security-baseline \
  --use-previous-template --capabilities CAPABILITY_IAM \
  --parameters ParameterKey=NotificationEmail,UsePreviousValue=true \
               ParameterKey=MonthlyBudgetUSD,UsePreviousValue=true \
               ParameterKey=WafMode,ParameterValue=Block

aws cloudformation wait stack-update-complete --stack-name day1-security-baseline
```

更新失败时堆栈回滚到更新前的状态。

## 删除

```bash
aws cloudformation delete-stack --stack-name day1-security-baseline
aws cloudformation wait stack-delete-complete --stack-name day1-security-baseline
```

删除堆栈**不会**关闭已开启的安全服务和账号级设置。

| 随堆栈移除 | 删除后保留 |
|---|---|
| 告警主题与邮件订阅、预算、费用异常告警订阅（以及由本堆栈创建的异常监控）、跟踪、Web ACL 及其关联、GuardDuty 告警规则与其他区域的转发规则、Bedrock 限制策略、默认主机管理配置（恢复为未配置）、密钥别名、函数的日志组、IAM 角色与 Lambda 函数 | GuardDuty 检测器、AWS Config 记录器、Security Hub、账号级 S3 阻止公开访问、EBS 默认加密、IMDSv2 默认值、日志存储桶及其中的日志、访问日志存储桶、两个存储桶的存储桶策略、KMS 密钥、GuardDuty AI Protection（由本堆栈开启时）、开启各服务时创建的服务关联角色（`AWSServiceRoleForConfig`、`AWSServiceRoleForSecurityHub` 以及 GuardDuty 的服务关联角色） |

删除跟踪后 GuardDuty 会生成一条低严重级别的发现 `Stealth:IAMUser/CloudTrailLoggingDisabled`，属于预期结果。

KMS 密钥是有意保留的：保留下来的日志存储桶中的 CloudTrail 日志文件以该密钥加密，没有密钥就无法读取。密钥在删除之前持续计费，之后创建的堆栈会使用新的密钥。删除堆栈前记下输出 `KmsKeyArn`、`LogBucketName` 与 `AccessLogBucketName`。不再需要这些日志时，清空两个存储桶（包括全部对象版本）并删除，然后计划删除密钥：

```bash
aws kms schedule-key-deletion --key-id <密钥 ID 或 KmsKeyArn> --pending-window-in-days 7
```

需要关闭保留的设置时，在对应区域执行：

```bash
# Security Hub。其创建的 AWS Config 规则由服务在后台清理，需数分钟；
# 清理完成前不要删除 Security Hub 的服务关联角色。
aws securityhub disable-security-hub --region <region>

# AWS Config
aws configservice stop-configuration-recorder --region <region> --configuration-recorder-name default
aws configservice delete-delivery-channel --region <region> --delivery-channel-name default
aws configservice delete-configuration-recorder --region <region> --configuration-recorder-name default

# 只关闭 GuardDuty AI Protection（保留检测器）
aws guardduty update-detector --region <region> --detector-id <detector-id> --features Name=AI_PROTECTION,Status=DISABLED

# GuardDuty
aws guardduty delete-detector --region <region> --detector-id <detector-id>

# EBS 默认加密与 IMDSv2 默认值
aws ec2 disable-ebs-encryption-by-default --region <region>
aws ec2 modify-instance-metadata-defaults --region <region> --http-tokens no-preference
```

服务关联角色是全局资源。只有在全部区域都已关闭对应服务之后才能删除（Security Hub 需等其 AWS Config 规则清理完毕）：

```bash
aws iam delete-service-linked-role --role-name AWSServiceRoleForSecurityHub
aws iam delete-service-linked-role --role-name AWSServiceRoleForConfig
```

## 费用

| 项目 | 计费方式 |
|---|---|
| AWS Budgets、Cost Anomaly Detection | 本用法不单独计费 |
| CloudTrail | 每个区域的第一份管理事件副本免费；日志存储按 Amazon S3 计费 |
| Amazon S3 | 日志存储桶，以及访问日志存储桶中的服务器访问日志：按存储量与请求计费 |
| AWS Config | 按记录的配置项数量计费 |
| GuardDuty | 每个区域 30 天试用，之后按分析的事件与日志量计费 |
| Security Hub CSPM | 30 天试用，之后按安全检查次数计费 |
| AWS WAF | 按 Web ACL、规则数量和请求数计费，未关联资源时同样计费 |
| Session Manager、IMDSv2、S3 阻止公开访问、EBS 默认加密 | 不单独计费 |
| GuardDuty AI Protection | 30 天试用，之后按量计费 |
| AWS KMS | 一个客户托管密钥：按月计费，另计请求费用。删除堆栈后密钥保留，在计划删除之前持续计费 |
| Lambda、EventBridge、SNS、CloudWatch Logs | 可忽略：函数只在堆栈操作时运行 |

当前价格见各服务的定价页面。

## 限制

- **单账号。** 模板不使用 AWS Organizations、AWS Control Tower 或 StackSets，不做任何跨账号配置。在这一个账号内，通过自定义资源覆盖全部已启用区域。
- **IAM Identity Center 与 root 用户 MFA 需手工完成。** 用于 AWS 账号访问的 IAM Identity Center 需在组织的管理账号中开启，或由委派管理员账号管理。账号属于他人管理的组织时（例如由代付方持有管理账号），需先与管理账号的持有方确认。
- 未启用的**可选区域**不会被处理。启用新区域后，以新的 `ReapplyToken` 更新堆栈。
- **AWS 中国区域与 AWS GovCloud (US)** 未经测试。
- **未在真实部署中验证的路径**：已附加策略的用户组内的 IAM 用户发起 Bedrock 调用（测试账号没有 IAM 用户；策略附加到用户组已检查，同一份策略文档已用角色测试）；Web ACL 实际拦截一次请求（只读取了规则配置，未发送恶意请求）；在从未打开过 Cost Explorer 的全新账号中部署；通过控制台创建堆栈。`aws guardduty delete-detector` 已执行，但在测试账号中被组织策略拒绝。未观察到真实的费用异常告警经加密主题送达；服务返回的订阅状态为已确认。
- **未配置 AWS WAF 日志。** Web ACL 的抽样请求保留三小时。需要完整的请求日志时（例如在改为 `Block` 之前核对 `Count` 的匹配情况），为 Web ACL 添加日志配置；日志目标的名称必须以 `aws-waf-logs-` 开头。见 [Logging AWS WAF protection pack (web ACL) traffic](https://docs.aws.amazon.com/waf/latest/developerguide/logging.html)。
- 主区域以外的区域出现问题（例如组织策略在该区域拒绝某项操作）不会导致堆栈失败，问题记录在 `BaselineWarnings` 中。

## 故障处理

| 现象 | 处理 |
|---|---|
| 创建失败，原因为 `With web ACL scope CLOUDFRONT the stack must be deployed in us-east-1` | 删除该堆栈；改用 `REGIONAL` 或 `NONE`，或在 us-east-1 部署 |
| 创建失败，原因为 `AdditionalRegions not enabled in this account` | 删除该堆栈，更正区域列表后重新创建 |
| 创建失败，原因为 `Failed: <region>/<item>/<error code>` | 主区域的该项目未能执行，常见原因为权限不足或组织策略限制。处理后删除堆栈并重新创建 |
| `BaselineWarnings` 不为 `none` | 所列的区域/项目/错误码未完成，其余项目已完成。处理后以新的 `ReapplyToken` 更新堆栈 |
| 未收到费用异常或 GuardDuty 邮件 | 邮件订阅尚未确认 |
| 失败后无法创建同名堆栈 | 失败的堆栈处于 `ROLLBACK_COMPLETE` 状态，先删除 |

## 测试

- `python3 test/dryrun.py <real|fresh> <Create|Delete> <home-region> [additional-regions] [true]`：在本地运行 Lambda 代码（最后一个可选参数用于开启 GuardDuty AI Protection 步骤）。所有写操作只按 API 模型校验参数并被拦截，不会产生任何变更；`fresh` 模拟一个尚未开启任何服务的账号。
- `python3 test/policies.py`：渲染模板中的全部身份策略、信任策略、存储桶策略、主题策略与密钥策略，并逐份执行 IAM Access Analyzer `ValidatePolicy`（需要 `cfn-lint`，使用其 YAML 加载器）。
- `python3 test/simulate.py`：用 IAM 策略模拟器检查 Bedrock 限制策略的三种形态。

2026-11-20 的一次部署测试（主区域 ap-southeast-1，24 个已启用区域）覆盖了：堆栈创建、三次更新、一次失败后回滚的更新、删除；GuardDuty 在已有检测器与没有检测器的区域；主区域与其他区域示例发现的告警；AWS WAF 模式切换；Bedrock 策略对真实模型调用的拒绝与放行。

模板 1.1 版于 2026-11-22 在相同环境中再次部署：创建、两次更新、删除。已检查：跟踪使用该密钥记录，日志文件以该密钥做 SSE-KMS 加密；主题已加密，主区域与其他区域示例发现的告警仍能送达；Cost Anomaly Detection 订阅状态为已确认；函数向其加密的日志组写入日志；通过 `WafResourceArn` 将 Web ACL 关联到一个内部 Application Load Balancer；在私有子网中启动一台没有实例配置文件、没有公网 IP 的实例，实例要求 IMDSv2（IMDSv1 请求返回 401），根卷已加密，并通过模板创建的角色注册到 Systems Manager、执行了一条命令；删除堆栈时移除了转发规则、重置了服务设置、移除了告警订阅，并保留了密钥与日志存储桶。

模板 1.2 版将参数 `BedrockAttachUsers` 替换为 `BedrockAttachGroups`，于 2026-11-22 在相同环境中部署，参数为 `CreateCloudTrail=false`、`EnableGuardDutyAiProtection=true`、一个允许的 IP 段和一个 IAM 用户组：创建、两次更新（移除用户组；重新加入用户组并增加第二个 IP 段）、删除。已检查：创建后策略已附加到用户组，两次更新分别解除和重新附加，删除堆栈时解除；GuardDuty AI Protection 在 18 个区域由关闭变为开启，另 6 个区域原已开启；未创建跟踪；验证脚本报告第 2–5、7、8 项通过。

模板 1.3 版为日志存储桶开启服务器访问日志（新增第二个存储桶，输出 `AccessLogBucketName`），`AWSManagedRulesKnownBadInputsRuleSet` 在两种模式下均拦截，删除堆栈时两个存储桶的存储桶策略一并保留。该版本于 2026-11-23 在相同环境中部署，参数为 `CreateCloudTrail=false`：创建、一次更新（`WafMode=Block` 并开启 PHP 规则组）、删除。已检查：日志存储桶的访问日志指向访问日志存储桶，首批访问日志对象在首次请求约 40 分钟后到达，以 SSE-S3 加密；`Count` 模式下已知恶意输入规则组为拦截、其余规则为计数，`Block` 模式下全部规则为拦截（依据 Web ACL 的配置读取结果，未发送恶意请求验证）；删除堆栈后两个存储桶及其存储桶策略仍然存在，访问日志配置仍然有效。

模板 1.4 版（即当前版本）调整了函数处理请求的方式。函数所操作的资源名称（告警主题、日志存储桶、角色、账号、主区域）改为取自函数自身的配置，不再取自请求；只有请求携带函数所属堆栈的 ID、且该堆栈正在执行操作时，函数才会执行。函数自行向 CloudFormation 返回结果，不记录响应 URL；失败原因只包含错误类型与错误代码，完整错误信息保留在函数日志中。密钥策略中 EventBridge 的语句增加 `aws:SourceAccount` 条件，函数的环境变量以该 KMS 密钥加密，核查脚本在无法读取配置时不再将该项计为通过。该版本于 2026-12-08 在测试账号中部署，主区域为 `us-west-2`，参数为 `CreateCloudTrail=false`：创建、一次更新（`AdditionalRegions`、`AnomalyThresholdUSD`、`WafMode=Block`）、一次因区域不存在而失败并回滚的更新、删除。已检查：函数日志中不含响应 URL；直接发给函数的请求在堆栈没有操作进行时、指定其他主题时、携带其他堆栈 ID 时均被拒绝，未产生任何变更；主区域与另一区域的示例发现均经加密主题送达告警；失败的更新在堆栈事件中显示了失败原因；删除堆栈时移除了转发规则、重置了服务设置并移除了告警订阅。

## 安全

安全由 AWS 与客户共同负责，见 [AWS 责任共担模型](https://aws.amazon.com/compliance/shared-responsibility-model/)。本示例只在一个账号内开启一组起步的控制措施；查看并处置发现与告警、访问管理以及工作负载自身的安全仍由您负责。

- Lambda 函数没有网络监听端口，只在堆栈操作时由 CloudFormation 调用。函数不采用请求中的资源名称：告警主题、日志存储桶、角色名称、账号与主区域取自函数自身的配置；请求必须携带函数所属堆栈的 ID，且该堆栈必须正在执行操作（对自身堆栈调用 `cloudformation:DescribeStacks`）。取值不一致的请求在做出任何变更之前即被拒绝。因此，有权直接调用该函数的身份至多只能重复堆栈本身已执行的操作，且仅限堆栈操作期间。其角色只有一份内联策略，列出明确的操作，不附加 AWS 托管策略。`Resource: "*"` 只用于不支持资源级权限的账号级设置与服务开启类操作，以及四个只读的列表调用（`config:DescribeConfigurationRecorders`、`config:DescribeConfigurationRecorderStatus`、`ce:GetAnomalyMonitors`、`ce:GetAnomalySubscriptions`）。其余操作均限定了资源：本账号的 GuardDuty 检测器、Security Hub 的 hub、AWS Config 记录器、唯一的一项 Systems Manager 服务设置、Cost Anomaly Detection 的监控与订阅、转发规则名称、函数所属的堆栈（`cloudformation:DescribeStacks`）、用于函数环境变量的 KMS 密钥 `kms:Decrypt`、`aws-service-role/` 路径下四个指定服务的服务关联角色创建、`iam:PassRole` 的三个角色 ARN，以及函数自己的日志组。
- 三个角色的信任策略只允许各自的服务主体（`lambda.amazonaws.com`、`events.amazonaws.com`、`ssm.amazonaws.com`），并带有 `aws:SourceAccount` 条件。
- KMS 密钥开启自动轮换。密钥策略允许：账号通过 IAM 管理该密钥；CloudTrail 只为本堆栈的跟踪使用（`aws:SourceArn` 加 CloudTrail 加密上下文）；Cost Anomaly Detection 只在代表本账号时使用（`aws:SourceAccount`）；CloudWatch Logs 只用于名称以堆栈名开头的日志组。EventBridge 只在代表本账号时使用（`aws:SourceAccount`）。
- 日志存储桶阻止公开访问、强制 TLS、启用版本控制与加密。存储桶策略只向两个服务授予写入权限：本堆栈的跟踪所属的 CloudTrail（`aws:SourceArn`）与同一账号的 AWS Config（`aws:SourceAccount`）。策略没有对其他写入方的显式拒绝：账号内的 IAM 身份如果自身策略允许对该存储桶执行 `s3:PutObject` 或 `s3:DeleteObject`，仍然可以写入或删除对象，请在 IAM 策略中限制这些权限。版本控制会保留对象的早期版本，CloudTrail 日志文件校验可以发现日志文件被修改或删除。其中的 CloudTrail 日志文件以该 KMS 密钥加密。删除堆栈时，存储桶及其存储桶策略一并保留，强制 TLS 的规则继续生效。
- 日志存储桶已开启服务器访问日志。访问日志写入第二个存储桶，该存储桶具有相同的保护（阻止公开访问、强制 TLS、启用版本控制、SSE-S3 加密，删除堆栈时连同存储桶策略一并保留），只接受代表本账号的 Amazon S3 日志服务写入（`aws:SourceAccount`）。该存储桶是日志链的末端，自身不再开启访问日志。
- Web ACL 中的 `AWSManagedRulesKnownBadInputsRuleSet` 始终拦截，其余规则由 `WafMode` 决定。
- 告警主题以该 KMS 密钥加密，只接受同一账号的 EventBridge 与 Cost Anomaly Detection 发布的消息。告警邮件包含发现类型、严重级别、账号 ID、区域、时间、标题和发现 ID。
- 函数的日志组以该 KMS 密钥加密，日志保留 90 天。函数记录请求类型、资源属性的名称、执行结果摘要和错误信息，不记录响应 URL。堆栈事件中显示的失败原因只包含错误类型与错误代码。函数的环境变量只包含资源名称，不包含机密信息，并以该 KMS 密钥加密。
- 函数的角色可以关闭它所开启的服务：删除堆栈时需要撤销转发规则、服务设置与告警订阅。函数只在堆栈操作期间运行；请在 IAM 策略中限制对该函数的 `lambda:InvokeFunction` 以及对该角色的 `iam:PassRole`。
- 已存在的 AWS Config 记录器保持不变，包括其记录范围；模板不检查其设置。核查脚本会报告记录器未开启的区域。
- 默认主机管理配置使实例可以通过 Session Manager 访问，但不开启会话日志。需要留存会话记录时，请在 Session Manager 首选项中配置会话日志。
- 日志存储桶未启用 S3 对象锁定。版本控制会保留早期版本，但拥有 `s3:DeleteObjectVersion` 权限的身份可以删除这些版本。需要一次写入、不可修改的存储时，请启用对象锁定，或将日志复制到独立的日志归档账号。
- 仓库中不包含凭证、账号 ID 或端点。

安全问题的报告方式见 [CONTRIBUTING](CONTRIBUTING.md#security-issue-notifications)。

## 许可

本项目采用 MIT-0 许可，见 [LICENSE](LICENSE) 文件。
