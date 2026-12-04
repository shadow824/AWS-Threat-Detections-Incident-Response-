data "aws_partition" "current" {}

locals {
  name_prefix = "${var.project_name}-m5"
  common_tags = {
    Project   = var.project_name
    Member    = "member-5-detection-response"
    ManagedBy = "terraform"
    Component = "DetectionResponse"
  }
  automation_document_name = "${local.name_prefix}-mark-ec2-incident"
  lambda_name             = "${local.name_prefix}-finding-handler"
  custom_action_name      = "M5Investigate"
  guardduty_enabled       = var.enable_guardduty
  security_hub_enabled    = var.enable_security_hub
}

# Detection services are enabled by default for this project; review existing account-level services and usage-based charges before apply.
resource "aws_guardduty_detector" "this" {
  count                       = var.enable_guardduty ? 1 : 0
  enable                      = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"
  tags                        = local.common_tags
}

resource "aws_securityhub_account" "this" {
  count                    = var.enable_security_hub ? 1 : 0
  enable_default_standards = false
  control_finding_generator = "SECURITY_CONTROL"
  auto_enable_controls      = true
}

resource "aws_securityhub_standards_subscription" "fsbp" {
  count         = var.enable_security_hub ? 1 : 0
  standards_arn = "arn:${data.aws_partition.current.partition}:securityhub:${var.aws_region}::standards/aws-foundational-security-best-practices/v/1.0.0"
  depends_on    = [aws_securityhub_account.this]

  # Security Hub may need several minutes to finish enabling the standard.
  timeouts {
    create = "10m"
  }
}

resource "aws_detective_graph" "this" {
  count = var.enable_detective ? 1 : 0
  tags  = local.common_tags
}

# Dedicated, least-privilege role for a non-destructive SSM Automation action.
resource "aws_iam_role" "ssm_automation" {
  name = "${local.name_prefix}-ssm-automation"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = { Service = "ssm.amazonaws.com" }
      Action = "sts:AssumeRole"
    }]
  })
  tags = local.common_tags
}

resource "aws_iam_role_policy" "ssm_automation" {
  name = "${local.name_prefix}-tag-incident-instance"
  role = aws_iam_role.ssm_automation.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["ec2:CreateTags"]
      Resource = "arn:${data.aws_partition.current.partition}:ec2:${var.aws_region}:${var.account_id}:instance/*"
      Condition = {
        StringEquals = { "aws:RequestTag/ManagedBy" = "member-5-detection-response" }
      }
    }]
  })
}

resource "aws_ssm_document" "incident_marker" {
  name            = local.automation_document_name
  document_type   = "Automation"
  document_format = "YAML"
  content = yamlencode({
    schemaVersion = "0.3"
    description  = "Non-disruptive response: mark a reported EC2 instance for human investigation. No stop, isolation, credential rotation, or deletion is performed."
    assumeRole    = "{{ AutomationAssumeRole }}"
    parameters = {
      AutomationAssumeRole = { type = "String", description = "SSM Automation role ARN" }
      InstanceId = { type = "String", description = "EC2 instance identified in a security finding" }
    }
    mainSteps = [{
      name   = "MarkIncident"
      action = "aws:executeAwsApi"
      inputs = {
        Service    = "ec2"
        Api        = "CreateTags"
        Resources  = ["{{ InstanceId }}"]
        Tags = [
          { Key = "SecurityIncident", Value = "Detected" },
          { Key = "ResponseStatus", Value = "NeedsHumanReview" },
          { Key = "ManagedBy", Value = "member-5-detection-response" }
        ]
      }
    }]
  })
  tags = local.common_tags
}

resource "aws_iam_role" "lambda" {
  name = "${local.name_prefix}-lambda-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action = "sts:AssumeRole"
    }]
  })
  tags = local.common_tags
}

resource "aws_iam_role_policy" "lambda" {
  name = "${local.name_prefix}-finding-response"
  role = aws_iam_role.lambda.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "arn:${data.aws_partition.current.partition}:logs:${var.aws_region}:${var.account_id}:log-group:/aws/lambda/${local.lambda_name}:*"
      },
      {
        Effect = "Allow"
        Action = ["ssm:StartAutomationExecution"]
        Resource = "arn:${data.aws_partition.current.partition}:ssm:${var.aws_region}:${var.account_id}:automation-definition/${local.automation_document_name}:*"
      },
      {
        Effect = "Allow"
        Action = ["iam:PassRole"]
        Resource = aws_iam_role.ssm_automation.arn
        Condition = { StringEquals = { "iam:PassedToService" = "ssm.amazonaws.com" } }
      }
    ]
  })
}

resource "aws_cloudwatch_log_group" "lambda" {
  name              = "/aws/lambda/${local.lambda_name}"
  retention_in_days = 30
  tags              = local.common_tags
}

resource "aws_lambda_function" "finding_handler" {
  function_name    = local.lambda_name
  role             = aws_iam_role.lambda.arn
  handler          = "handler.lambda_handler"
  runtime          = "python3.12"
  filename         = "${path.module}/lambda/finding_handler.zip"
  source_code_hash = filebase64sha256("${path.module}/lambda/finding_handler.zip")
  timeout          = 30
  memory_size      = 128
  environment {
    variables = {
      AUTOMATION_DOCUMENT_NAME = aws_ssm_document.incident_marker.name
      AUTOMATION_ROLE_ARN      = aws_iam_role.ssm_automation.arn
      ENABLE_AUTOMATION        = tostring(var.enable_automatic_tagging)
    }
  }
  depends_on       = [aws_iam_role_policy.lambda, aws_cloudwatch_log_group.lambda]
  tags             = local.common_tags
}

# GuardDuty findings route to the same handler when the detector is enabled.
resource "aws_cloudwatch_event_rule" "guardduty_findings" {
  count       = var.enable_guardduty ? 1 : 0
  name        = "${local.name_prefix}-guardduty-findings"
  description = "Route GuardDuty findings to Member 5 response workflow."
  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
  })
  tags = local.common_tags
}

resource "aws_cloudwatch_event_target" "guardduty_lambda" {
  count     = var.enable_guardduty ? 1 : 0
  rule      = aws_cloudwatch_event_rule.guardduty_findings[0].name
  target_id = "member5-finding-handler"
  arn       = aws_lambda_function.finding_handler.arn
}

resource "aws_lambda_permission" "guardduty_events" {
  count         = var.enable_guardduty ? 1 : 0
  statement_id  = "AllowGuardDutyEventBridgeInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.finding_handler.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.guardduty_findings[0].arn
}

# Security Hub findings and custom actions share the same response entry point.
resource "aws_cloudwatch_event_rule" "securityhub_findings" {
  count       = var.enable_security_hub ? 1 : 0
  name        = "${local.name_prefix}-securityhub-findings"
  description = "Route Security Hub findings to Member 5 response workflow."
  event_pattern = jsonencode({
    source        = ["aws.securityhub"]
    "detail-type" = ["Security Hub Findings - Imported"]
  })
  tags = local.common_tags
}

resource "aws_cloudwatch_event_target" "securityhub_lambda" {
  count     = var.enable_security_hub ? 1 : 0
  rule      = aws_cloudwatch_event_rule.securityhub_findings[0].name
  target_id = "member5-finding-handler"
  arn       = aws_lambda_function.finding_handler.arn
}

resource "aws_lambda_permission" "securityhub_events" {
  count         = var.enable_security_hub ? 1 : 0
  statement_id  = "AllowSecurityHubEventBridgeInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.finding_handler.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.securityhub_findings[0].arn
}

resource "aws_securityhub_action_target" "investigate" {
  count       = var.enable_security_hub ? 1 : 0
  name        = "Member5Investigate"
  identifier  = local.custom_action_name
  description = "Send selected finding to Member 5 investigation workflow."

  # A custom action can only be created after Security Hub CSPM is subscribed.
  depends_on = [aws_securityhub_standards_subscription.fsbp]
}

resource "aws_cloudwatch_event_rule" "securityhub_custom_action" {
  count       = var.enable_security_hub ? 1 : 0
  name        = "${local.name_prefix}-custom-action"
  description = "Route the Member 5 Security Hub custom action to the response handler."
  event_pattern = jsonencode({
    source        = ["aws.securityhub"]
    "detail-type" = ["Security Hub Findings - Custom Action"]
    detail = { actionTargetArn = [aws_securityhub_action_target.investigate[0].arn] }
  })
  tags = local.common_tags
}

resource "aws_cloudwatch_event_target" "custom_action_lambda" {
  count     = var.enable_security_hub ? 1 : 0
  rule      = aws_cloudwatch_event_rule.securityhub_custom_action[0].name
  target_id = "member5-custom-action-handler"
  arn       = aws_lambda_function.finding_handler.arn
}

resource "aws_lambda_permission" "custom_action_events" {
  count         = var.enable_security_hub ? 1 : 0
  statement_id  = "AllowSecurityHubCustomActionInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.finding_handler.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.securityhub_custom_action[0].arn
}
