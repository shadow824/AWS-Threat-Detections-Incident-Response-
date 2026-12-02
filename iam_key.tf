variable "iamkey_dry_run" {
  description = "When true, the key deactivation Lambda only logs and changes nothing"
  type        = bool
  default     = true
}

variable "alert_email" {
  description = "Optional email for IR alerts (needs confirmation click). Empty = no subscription"
  type        = string
  default     = ""
}

resource "aws_sns_topic" "ir_alerts" {
  name = "ir-alerts"
}

resource "aws_sns_topic_subscription" "ir_alerts_email" {
  count     = var.alert_email == "" ? 0 : 1
  topic_arn = aws_sns_topic.ir_alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

data "archive_file" "deactivate_key" {
  type        = "zip"
  source_dir  = "${path.module}/lambda/deactivate_key"
  output_path = "${path.module}/deactivate_key.zip"
  excludes    = ["__pycache__", "test_event.json"]
}

resource "aws_iam_role" "deactivate_key" {
  name = "ir-deactivate-key-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "deactivate_key_logs" {
  role       = aws_iam_role.deactivate_key.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy" "deactivate_key" {
  name = "ir-deactivate-key-policy"
  role = aws_iam_role.deactivate_key.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "iam:UpdateAccessKey"
        Resource = "*"
      },
      {
        Effect   = "Allow"
        Action   = "sns:Publish"
        Resource = aws_sns_topic.ir_alerts.arn
      }
    ]
  })
}

resource "aws_lambda_function" "deactivate_key" {
  function_name    = "ir-deactivate-key"
  role             = aws_iam_role.deactivate_key.arn
  runtime          = "python3.12"
  handler          = "handler.lambda_handler"
  filename         = data.archive_file.deactivate_key.output_path
  source_code_hash = data.archive_file.deactivate_key.output_base64sha256
  timeout          = 60

  environment {
    variables = {
      DRY_RUN       = tostring(var.iamkey_dry_run)
      SNS_TOPIC_ARN = aws_sns_topic.ir_alerts.arn
    }
  }
}

resource "aws_cloudwatch_event_rule" "guardduty_accesskey" {
  name        = "ir-guardduty-accesskey-high-severity"
  description = "High severity GuardDuty findings on IAM access keys"

  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    detail = {
      severity = [{ numeric = [">=", 7] }]
      resource = { resourceType = ["AccessKey"] }
    }
  })
}

resource "aws_cloudwatch_event_target" "deactivate_key" {
  rule = aws_cloudwatch_event_rule.guardduty_accesskey.name
  arn  = aws_lambda_function.deactivate_key.arn
}

resource "aws_lambda_permission" "eventbridge_deactivate_key" {
  statement_id  = "AllowEventBridgeInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.deactivate_key.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.guardduty_accesskey.arn
}