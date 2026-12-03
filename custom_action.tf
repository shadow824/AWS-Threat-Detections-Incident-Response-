# Security Hub custom action: "Isolate EC2" button on any finding.
# It triggers the same Lambda used for automated GuardDuty containment.

resource "aws_securityhub_action_target" "isolate_ec2" {
  identifier  = "IsolateEC2"
  name        = "Isolate EC2"
  description = "Isolate the EC2 instance of this finding (ir-isolate-ec2)"

  depends_on = [aws_securityhub_account.ir]
}

resource "aws_cloudwatch_event_rule" "securityhub_isolate_ec2" {
  name        = "ir-securityhub-isolate-ec2"
  description = "Security Hub custom action: Isolate EC2"

  event_pattern = jsonencode({
    source        = ["aws.securityhub"]
    "detail-type" = ["Security Hub Findings - Custom Action"]
    resources     = [aws_securityhub_action_target.isolate_ec2.arn]
  })
}

resource "aws_cloudwatch_event_target" "securityhub_isolate_ec2" {
  rule = aws_cloudwatch_event_rule.securityhub_isolate_ec2.name
  arn  = aws_lambda_function.isolate_ec2.arn
}

resource "aws_lambda_permission" "securityhub_isolate_ec2" {
  statement_id  = "AllowSecurityHubActionInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.isolate_ec2.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.securityhub_isolate_ec2.arn
}