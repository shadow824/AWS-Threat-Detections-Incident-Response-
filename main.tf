data "aws_caller_identity" "current" {}

data "aws_partition" "current" {}

locals {
  name_prefix       = "${var.project_name}-audit"
  bucket_name       = "${local.name_prefix}-${data.aws_caller_identity.current.account_id}-${var.aws_region}"
  cloudtrail_prefix = "cloudtrail"
  config_prefix     = "config"
  cw_log_group_name = "/aws/cloudtrail/${var.project_name}"
  athena_database   = "audit_logs"
  athena_workgroup  = "${var.project_name}-audit"
  common_tags = {
    Component = "AuditLogs"
    Owner     = "Member1"
  }
}

resource "aws_s3_bucket" "audit" {
  bucket        = local.bucket_name
  force_destroy = false
  tags          = local.common_tags
}

resource "aws_s3_bucket_public_access_block" "audit" {
  bucket                  = aws_s3_bucket.audit.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "audit" {
  bucket = aws_s3_bucket.audit.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "audit" {
  bucket = aws_s3_bucket.audit.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_versioning" "audit" {
  bucket = aws_s3_bucket.audit.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "audit" {
  bucket = aws_s3_bucket.audit.id
  rule {
    id     = "audit-log-retention"
    status = "Enabled"
    filter {}
    expiration {
      days = var.s3_log_retention_days
    }
    noncurrent_version_expiration {
      noncurrent_days = 30
    }
  }
  depends_on = [aws_s3_bucket_versioning.audit]
}

resource "aws_cloudwatch_log_group" "cloudtrail" {
  name              = local.cw_log_group_name
  retention_in_days = var.log_retention_days
  tags              = local.common_tags
}

resource "aws_iam_role" "cloudtrail_to_cloudwatch" {
  name = "${local.name_prefix}-cloudwatch-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = { Service = "cloudtrail.amazonaws.com" }
      Action = "sts:AssumeRole"
    }]
  })
  tags = local.common_tags
}

resource "aws_iam_role_policy" "cloudtrail_to_cloudwatch" {
  name = "${local.name_prefix}-cloudwatch-policy"
  role = aws_iam_role.cloudtrail_to_cloudwatch.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "logs:CreateLogStream",
        "logs:PutLogEvents"
      ]
      Resource = "${aws_cloudwatch_log_group.cloudtrail.arn}:*"
    }]
  })
}

resource "aws_cloudtrail" "audit" {
  name                          = "${local.name_prefix}-trail"
  s3_bucket_name                = aws_s3_bucket.audit.id
  s3_key_prefix                 = local.cloudtrail_prefix
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_logging                = true
  enable_log_file_validation    = true
  cloud_watch_logs_group_arn    = "${aws_cloudwatch_log_group.cloudtrail.arn}:*"
  cloud_watch_logs_role_arn     = aws_iam_role.cloudtrail_to_cloudwatch.arn

  event_selector {
    read_write_type           = "All"
    include_management_events = true

    dynamic "data_resource" {
      for_each = toset(var.cloudtrail_data_event_bucket_arns)
      content {
        type   = "AWS::S3::Object"
        values = [data_resource.value]
      }
    }
  }

  depends_on = [
    aws_s3_bucket_policy.audit,
    aws_iam_role_policy.cloudtrail_to_cloudwatch
  ]
  tags = local.common_tags
}

resource "aws_iam_role" "config" {
  name = "${local.name_prefix}-config-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = { Service = "config.amazonaws.com" }
      Action = "sts:AssumeRole"
    }]
  })
  tags = local.common_tags
}

resource "aws_iam_role_policy_attachment" "config_managed" {
  role       = aws_iam_role.config.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/service-role/AWS_ConfigRole"
}

resource "aws_iam_role_policy" "config_bucket_access" {
  name = "${local.name_prefix}-config-bucket-access"
  role = aws_iam_role.config.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = ["s3:GetBucketAcl", "s3:ListBucket"]
      Resource = aws_s3_bucket.audit.arn
    },{
      Effect = "Allow"
      Action = ["s3:PutObject"]
      Resource = "${aws_s3_bucket.audit.arn}/${local.config_prefix}/AWSLogs/${data.aws_caller_identity.current.account_id}/Config/*"
      Condition = {
        StringEquals = { "s3:x-amz-acl" = "bucket-owner-full-control" }
      }
    }]
  })
}

resource "aws_config_configuration_recorder" "audit" {
  name     = "${local.name_prefix}-recorder"
  role_arn = aws_iam_role.config.arn
  recording_group {
    all_supported                 = true
    include_global_resource_types = true
  }
  depends_on = [aws_iam_role_policy_attachment.config_managed]
}

resource "aws_config_delivery_channel" "audit" {
  name           = "${local.name_prefix}-delivery"
  s3_bucket_name = aws_s3_bucket.audit.bucket
  s3_key_prefix  = local.config_prefix
  depends_on = [
    aws_config_configuration_recorder.audit,
    aws_iam_role_policy.config_bucket_access,
    aws_s3_bucket_policy.audit
  ]
}

resource "aws_config_configuration_recorder_status" "audit" {
  name       = aws_config_configuration_recorder.audit.name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.audit]
}

resource "aws_athena_workgroup" "audit" {
  name = local.athena_workgroup
  configuration {
    enforce_workgroup_configuration    = true
    publish_cloudwatch_metrics_enabled = true
    bytes_scanned_cutoff_per_query     = var.athena_bytes_scanned_cutoff
    result_configuration {
      output_location = "s3://${aws_s3_bucket.audit.bucket}/athena/results/"
      encryption_configuration {
        encryption_option = "SSE_S3"
      }
    }
  }
  tags = local.common_tags
}

# The existing Glue database is external to this stack.
# Terraform does not create, read, update, or delete its lifecycle.



# CloudTrail table in the existing Glue database, queried through Athena.
resource "aws_glue_catalog_table" "cloudtrail_events" {
  name          = "cloudtrail_events"
  database_name = local.athena_database
  table_type    = "EXTERNAL_TABLE"

  parameters = {
    EXTERNAL                    = "TRUE"
    "projection.enabled"       = "true"
    "projection.region.type"   = "enum"
    "projection.region.values" = var.aws_region
    "projection.year.type"     = "integer"
    "projection.year.range"    = "2024,2035"
    "projection.month.type"    = "integer"
    "projection.month.range"   = "1,12"
    "projection.month.digits"  = "2"
    "projection.day.type"      = "integer"
    "projection.day.range"     = "1,31"
    "projection.day.digits"    = "2"
    "storage.location.template" = "s3://${aws_s3_bucket.audit.bucket}/${local.cloudtrail_prefix}/AWSLogs/${data.aws_caller_identity.current.account_id}/CloudTrail/$${region}/$${year}/$${month}/$${day}/"
  }

  storage_descriptor {
    location      = "s3://${aws_s3_bucket.audit.bucket}/${local.cloudtrail_prefix}/AWSLogs/${data.aws_caller_identity.current.account_id}/CloudTrail/"
    input_format  = "org.apache.hadoop.mapred.TextInputFormat"
    output_format = "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat"

    ser_de_info {
      name                  = "cloudtrail-json-serde"
      serialization_library = "org.openx.data.jsonserde.JsonSerDe"
    }

    columns {
      name = "eventversion"
      type = "string"
    }
    columns {
      name = "useridentity"
      type = "struct<type:string,principalid:string,arn:string,accountid:string,invokedby:string,accesskeyid:string,username:string,sessioncontext:struct<attributes:struct<mfaauthenticated:string,creationdate:string>,sessionissuer:struct<type:string,principalid:string,arn:string,accountid:string,username:string>>>"
    }
    columns {
      name = "eventtime"
      type = "string"
    }
    columns {
      name = "eventsource"
      type = "string"
    }
    columns {
      name = "eventname"
      type = "string"
    }
    columns {
      name = "awsregion"
      type = "string"
    }
    columns {
      name = "sourceipaddress"
      type = "string"
    }
    columns {
      name = "useragent"
      type = "string"
    }
    columns {
      name = "errorcode"
      type = "string"
    }
    columns {
      name = "errormessage"
      type = "string"
    }
    columns {
      name = "requestparameters"
      type = "string"
    }
    columns {
      name = "responseelements"
      type = "string"
    }
    columns {
      name = "additionaleventdata"
      type = "string"
    }
    columns {
      name = "requestid"
      type = "string"
    }
    columns {
      name = "eventid"
      type = "string"
    }
    columns {
      name = "resources"
      type = "array<struct<arn:string,accountid:string,type:string>>"
    }
    columns {
      name = "eventtype"
      type = "string"
    }
    columns {
      name = "apiversion"
      type = "string"
    }
    columns {
      name = "readonly"
      type = "string"
    }
    columns {
      name = "recipientaccountid"
      type = "string"
    }
    columns {
      name = "serviceeventdetails"
      type = "string"
    }
    columns {
      name = "sharedeventid"
      type = "string"
    }
    columns {
      name = "vpcendpointid"
      type = "string"
    }
  }

  partition_keys {
    name = "region"
    type = "string"
  }
  partition_keys {
    name = "year"
    type = "string"
  }
  partition_keys {
    name = "month"
    type = "string"
  }
  partition_keys {
    name = "day"
    type = "string"
  }

  depends_on = [aws_cloudtrail.audit]
}

resource "aws_s3_bucket_policy" "audit" {
  bucket = aws_s3_bucket.audit.id
  policy = data.aws_iam_policy_document.audit_bucket.json
}

data "aws_iam_policy_document" "audit_bucket" {
  statement {
    sid    = "DenyInsecureTransport"
    effect = "Deny"
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.audit.arn, "${aws_s3_bucket.audit.arn}/*"]
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }

  statement {
    sid    = "AllowCloudTrailBucketAclCheck"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.audit.arn]
  }

  statement {
    sid    = "AllowCloudTrailWrite"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.audit.arn}/${local.cloudtrail_prefix}/AWSLogs/${data.aws_caller_identity.current.account_id}/*"]
    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
  }

  statement {
    sid    = "AllowConfigBucketAclCheck"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }
    actions   = ["s3:GetBucketAcl", "s3:ListBucket"]
    resources = [aws_s3_bucket.audit.arn]
  }

  statement {
    sid    = "AllowConfigWrite"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["config.amazonaws.com"]
    }
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.audit.arn}/${local.config_prefix}/AWSLogs/${data.aws_caller_identity.current.account_id}/Config/*"]
    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
  }
}


# Member 2 — Network Monitoring & Forensics (child module)
module "member2_network_monitoring" {
  source = "./member-2-network-monitoring-forensics/terraform"

  project_name                   = var.project_name
  aws_region                     = var.aws_region
  vpc_id                         = aws_vpc.network.id
  create_alb_logs_bucket         = true
  flow_logs_retention_days       = 90
  alb_logs_retention_days        = 365
  rejected_flows_alarm_threshold = 100
}


# Member 3 — S3 Security & Data Analytics (child module)
# Reuses Member 1's existing CloudTrail trail, audit database and Athena workgroup.
module "member3_s3_security" {
  source = "./member-3-s3-security/terraform"

  project_name           = var.project_name
  aws_region             = var.aws_region
  audit_database_name    = local.athena_database
  audit_workgroup_name   = aws_athena_workgroup.audit.name
  monitored_buckets = concat(
    [
      aws_s3_bucket.audit.bucket,
      module.member2_network_monitoring.alb_logs_bucket_name,
    ],
    var.member3_monitored_buckets
  )
  create_simulation_bucket = var.member3_create_simulation_bucket
  evidence_retention_days  = var.member3_evidence_retention_days
  enable_access_analyzer  = var.member3_enable_access_analyzer
  storage_role_name       = var.member3_storage_role_name
}


# Member 4 — Security Assessment
# Reuses Member 1's Config recorder, CloudTrail table, and Athena workgroup.
module "member4_security_assessment" {
  source = "./member-4-security-assessment/terraform"

  project_name         = var.project_name
  audit_database_name  = local.athena_database
  audit_workgroup_name = aws_athena_workgroup.audit.name

  enable_config_rules = var.member4_enable_config_rules
  enable_inspector    = var.member4_enable_inspector
  enable_macie        = var.member4_enable_macie

  depends_on = [aws_config_configuration_recorder_status.audit]
}


# Member 5 — Detection & Response
# Consumes outputs from Members 1–4; does not create duplicate audit/network/storage/assessment foundations.
module "member5_detection_response" {
  source = "./member-5-detection-response/terraform"

  project_name = var.project_name
  aws_region   = var.aws_region
  account_id   = data.aws_caller_identity.current.account_id

  enable_guardduty       = var.member5_enable_guardduty
  enable_security_hub    = var.member5_enable_security_hub
  enable_detective       = var.member5_enable_detective
  enable_automatic_tagging = var.member5_enable_automatic_tagging

  audit_trail_name      = aws_cloudtrail.audit.name
  audit_log_group_name  = aws_cloudwatch_log_group.cloudtrail.name
  vpc_id                = aws_vpc.network.id
  flow_logs_group_name  = module.member2_network_monitoring.vpc_flow_logs_group_name
  rejected_flows_alarm_name = module.member2_network_monitoring.rejected_flows_alarm_name
  s3_access_log_bucket  = module.member3_s3_security.member3_s3_security_handoff.access_log_bucket
  s3_evidence_bucket    = module.member3_s3_security.member3_s3_security_handoff.evidence_bucket
  member4_config_rule_names = module.member4_security_assessment.config_rule_names
  member4_inspector_enabled = module.member4_security_assessment.inspector_enabled
  member4_macie_enabled     = module.member4_security_assessment.macie_enabled

  depends_on = [
    aws_cloudtrail.audit,
    module.member2_network_monitoring,
    module.member3_s3_security,
    module.member4_security_assessment
  ]
}


# Member 1 — Notify on attempted changes to the centralized Audit S3 bucket.
# CloudTrail management events are delivered to the existing CloudWatch log group.
resource "aws_sns_topic" "audit_security_alerts" {
  name = "${local.name_prefix}-security-alerts"
  tags = local.common_tags
}

resource "aws_sns_topic_subscription" "audit_security_alerts_email" {
  topic_arn = aws_sns_topic.audit_security_alerts.arn
  protocol  = "email"
  endpoint  = trimspace(var.audit_alert_email)
}

data "aws_iam_policy_document" "audit_security_alerts_topic" {
  statement {
    sid    = "AllowCloudWatchAlarmsToPublish"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["cloudwatch.amazonaws.com"]
    }

    actions = ["sns:Publish"]
    resources = [
      aws_sns_topic.audit_security_alerts.arn
    ]

    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values = [
        "arn:${data.aws_partition.current.partition}:cloudwatch:${var.aws_region}:${data.aws_caller_identity.current.account_id}:alarm:${local.name_prefix}-*"
      ]
    }
  }
}

resource "aws_sns_topic_policy" "audit_security_alerts" {
  arn    = aws_sns_topic.audit_security_alerts.arn
  policy = data.aws_iam_policy_document.audit_security_alerts_topic.json
}

# These filters detect actual API requests (successful or denied) to change
# the Audit bucket configuration. They cannot detect an unsubmitted intention.
resource "aws_cloudwatch_log_metric_filter" "audit_bucket_policy_changes" {
  name           = "${local.name_prefix}-bucket-policy-change-attempts"
  log_group_name = aws_cloudwatch_log_group.cloudtrail.name
  pattern        = "{ ($.eventSource = \"s3.amazonaws.com\") && (($.eventName = \"PutBucketPolicy\") || ($.eventName = \"DeleteBucketPolicy\") || ($.eventName = \"PutBucketAcl\") || ($.eventName = \"PutBucketPublicAccessBlock\") || ($.eventName = \"DeleteBucketPublicAccessBlock\")) && ($.requestParameters.bucketName = \"${aws_s3_bucket.audit.bucket}\") }"

  metric_transformation {
    name      = "AuditBucketPolicyChangeAttempts"
    namespace = "DEPI/AuditSecurity"
    value     = "1"
  }
}

resource "aws_cloudwatch_log_metric_filter" "audit_bucket_protection_changes" {
  name           = "${local.name_prefix}-bucket-protection-change-attempts"
  log_group_name = aws_cloudwatch_log_group.cloudtrail.name
  pattern        = "{ ($.eventSource = \"s3.amazonaws.com\") && (($.eventName = \"PutBucketEncryption\") || ($.eventName = \"DeleteBucketEncryption\") || ($.eventName = \"PutBucketVersioning\") || ($.eventName = \"PutBucketLifecycle\") || ($.eventName = \"DeleteBucketLifecycle\")) && ($.requestParameters.bucketName = \"${aws_s3_bucket.audit.bucket}\") }"

  metric_transformation {
    name      = "AuditBucketProtectionChangeAttempts"
    namespace = "DEPI/AuditSecurity"
    value     = "1"
  }
}

resource "aws_cloudwatch_log_metric_filter" "audit_bucket_deletion_attempts" {
  name           = "${local.name_prefix}-bucket-deletion-attempts"
  log_group_name = aws_cloudwatch_log_group.cloudtrail.name
  pattern        = "{ ($.eventSource = \"s3.amazonaws.com\") && ($.eventName = \"DeleteBucket\") && ($.requestParameters.bucketName = \"${aws_s3_bucket.audit.bucket}\") }"

  metric_transformation {
    name      = "AuditBucketDeletionAttempts"
    namespace = "DEPI/AuditSecurity"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "audit_bucket_policy_changes" {
  alarm_name          = "${local.name_prefix}-bucket-policy-change-attempt"
  alarm_description   = "An API attempt to modify the centralized Audit S3 bucket policy, ACL, or public access settings was recorded by CloudTrail."
  namespace           = "DEPI/AuditSecurity"
  metric_name         = "AuditBucketPolicyChangeAttempts"
  statistic           = "Sum"
  period              = 60
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.audit_security_alerts.arn]
  depends_on          = [aws_sns_topic_policy.audit_security_alerts]
  tags                = local.common_tags
}

resource "aws_cloudwatch_metric_alarm" "audit_bucket_protection_changes" {
  alarm_name          = "${local.name_prefix}-bucket-protection-change-attempt"
  alarm_description   = "An API attempt to modify Audit S3 encryption, versioning, or lifecycle protection was recorded by CloudTrail."
  namespace           = "DEPI/AuditSecurity"
  metric_name         = "AuditBucketProtectionChangeAttempts"
  statistic           = "Sum"
  period              = 60
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.audit_security_alerts.arn]
  depends_on          = [aws_sns_topic_policy.audit_security_alerts]
  tags                = local.common_tags
}

resource "aws_cloudwatch_metric_alarm" "audit_bucket_deletion_attempts" {
  alarm_name          = "${local.name_prefix}-bucket-deletion-attempt"
  alarm_description   = "An API attempt to delete the centralized Audit S3 bucket was recorded by CloudTrail."
  namespace           = "DEPI/AuditSecurity"
  metric_name         = "AuditBucketDeletionAttempts"
  statistic           = "Sum"
  period              = 60
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.audit_security_alerts.arn]
  depends_on          = [aws_sns_topic_policy.audit_security_alerts]
  tags                = local.common_tags
}
