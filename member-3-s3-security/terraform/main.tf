############################################################
# Member 3 - S3 Security & Data Analytics (child module)
# Uses the root stack's existing Athena workgroup and audit DB.
# Does NOT create a backend, provider, CloudTrail, Config, or Flow Logs.
############################################################

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  s3sec_log_bucket      = "s3sec-access-logs-${data.aws_caller_identity.current.account_id}-${var.aws_region}"
  s3sec_evidence_bucket = "s3sec-evidence-${data.aws_caller_identity.current.account_id}-${var.aws_region}"
  s3sec_sim_bucket      = "s3sec-sim-${data.aws_caller_identity.current.account_id}-${var.aws_region}"
  s3sec_logged_buckets  = concat(var.monitored_buckets, var.create_simulation_bucket ? [local.s3sec_sim_bucket] : [])
  s3sec_source_bucket_arns = [
    for bucket_name in local.s3sec_logged_buckets : "arn:${data.aws_partition.current.partition}:s3:::${bucket_name}"
  ]

  s3sec_columns = [
    { name = "bucketowner", type = "string" },
    { name = "bucket_name", type = "string" },
    { name = "requestdatetime", type = "string" },
    { name = "remoteip", type = "string" },
    { name = "requester", type = "string" },
    { name = "requestid", type = "string" },
    { name = "operation", type = "string" },
    { name = "key", type = "string" },
    { name = "request_uri", type = "string" },
    { name = "httpstatus", type = "string" },
    { name = "errorcode", type = "string" },
    { name = "bytessent", type = "bigint" },
    { name = "objectsize", type = "bigint" },
    { name = "totaltime", type = "string" },
    { name = "turnaroundtime", type = "string" },
    { name = "referrer", type = "string" },
    { name = "useragent", type = "string" },
    { name = "versionid", type = "string" },
    { name = "hostid", type = "string" },
    { name = "sigv", type = "string" },
    { name = "ciphersuite", type = "string" },
    { name = "authtype", type = "string" },
    { name = "endpoint", type = "string" },
    { name = "tlsversion", type = "string" },
    { name = "accesspointarn", type = "string" },
    { name = "aclrequired", type = "string" },
  ]

  common_tags = {
    Component = "S3Security"
    Member    = "member-3-storage-security"
  }
}

############################ Centralized S3 server-access-log destination
# Separate from Member 1's audit bucket and Member 2's ALB log bucket.
# S3 server access logging requires a dedicated destination bucket.
resource "aws_s3_bucket" "s3sec_access_logs" {
  bucket = local.s3sec_log_bucket
  tags   = local.common_tags
}

resource "aws_s3_bucket_public_access_block" "s3sec_access_logs" {
  bucket                  = aws_s3_bucket.s3sec_access_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "s3sec_access_logs" {
  bucket = aws_s3_bucket.s3sec_access_logs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "s3sec_access_logs" {
  bucket = aws_s3_bucket.s3sec_access_logs.id
  rule {
    id     = "expire-access-logs"
    status = "Enabled"
    filter {}
    expiration {
      days = var.s3_logs_expire_days
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

data "aws_iam_policy_document" "s3sec_access_logs" {
  dynamic "statement" {
    for_each = length(local.s3sec_source_bucket_arns) > 0 ? [true] : []
    content {
      sid    = "AllowS3ServerAccessLogDeliveryFromConfiguredBuckets"
      effect = "Allow"
      principals {
        type        = "Service"
        identifiers = ["logging.s3.amazonaws.com"]
      }
      actions   = ["s3:PutObject"]
      resources = ["${aws_s3_bucket.s3sec_access_logs.arn}/*"]
      condition {
        test     = "StringEquals"
        variable = "aws:SourceAccount"
        values   = [data.aws_caller_identity.current.account_id]
      }
      condition {
        test     = "ArnLike"
        variable = "aws:SourceArn"
        values   = local.s3sec_source_bucket_arns
      }
    }
  }

  statement {
    sid    = "DenyInsecureTransport"
    effect = "Deny"
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.s3sec_access_logs.arn, "${aws_s3_bucket.s3sec_access_logs.arn}/*"]
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "s3sec_access_logs" {
  bucket     = aws_s3_bucket.s3sec_access_logs.id
  policy     = data.aws_iam_policy_document.s3sec_access_logs.json
  depends_on = [aws_s3_bucket_public_access_block.s3sec_access_logs]
}

############################ Evidence bucket (Object Lock)
resource "aws_s3_bucket" "s3sec_evidence" {
  bucket              = local.s3sec_evidence_bucket
  object_lock_enabled = true
  tags                = local.common_tags
}

resource "aws_s3_bucket_versioning" "s3sec_evidence" {
  bucket = aws_s3_bucket.s3sec_evidence.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "s3sec_evidence" {
  bucket     = aws_s3_bucket.s3sec_evidence.id
  depends_on = [aws_s3_bucket_versioning.s3sec_evidence]
  rule {
    default_retention {
      mode = "GOVERNANCE"
      days = var.evidence_retention_days
    }
  }
}

resource "aws_s3_bucket_public_access_block" "s3sec_evidence" {
  bucket                  = aws_s3_bucket.s3sec_evidence.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "s3sec_evidence" {
  bucket = aws_s3_bucket.s3sec_evidence.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

data "aws_iam_policy_document" "s3sec_evidence" {
  statement {
    sid    = "DenyInsecureTransport"
    effect = "Deny"
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.s3sec_evidence.arn, "${aws_s3_bucket.s3sec_evidence.arn}/*"]
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "s3sec_evidence" {
  bucket     = aws_s3_bucket.s3sec_evidence.id
  policy     = data.aws_iam_policy_document.s3sec_evidence.json
  depends_on = [aws_s3_bucket_public_access_block.s3sec_evidence]
}

############################ Optional lab-only simulation bucket
# Disabled by default. It is never a substitute for a production bucket.
resource "aws_s3_bucket" "s3sec_sim" {
  count         = var.create_simulation_bucket ? 1 : 0
  bucket        = local.s3sec_sim_bucket
  force_destroy = false
  tags          = merge(local.common_tags, { Purpose = "LabOnly" })
}

resource "aws_s3_bucket_public_access_block" "s3sec_sim" {
  count                   = var.create_simulation_bucket ? 1 : 0
  bucket                  = aws_s3_bucket.s3sec_sim[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

############################ S3 Server Access Logging for configured buckets
# Add only existing source buckets whose logging is not already managed elsewhere.
resource "aws_s3_bucket_logging" "s3sec_monitored" {
  for_each = toset(local.s3sec_logged_buckets)

  bucket        = each.value
  target_bucket = aws_s3_bucket.s3sec_access_logs.id
  target_prefix = "${each.value}/"

  depends_on = [
    aws_s3_bucket.s3sec_sim,
    aws_s3_bucket_policy.s3sec_access_logs,
  ]
}

############################ Glue/Athena for S3 Server Access Logs
resource "aws_glue_catalog_database" "s3sec" {
  name        = var.member3_athena_database
  description = "Member 3 - S3 security analytics"
}

resource "aws_glue_catalog_table" "s3_access_logs" {
  name          = "s3_access_logs"
  database_name = aws_glue_catalog_database.s3sec.name
  table_type    = "EXTERNAL_TABLE"
  parameters    = { EXTERNAL = "TRUE" }

  storage_descriptor {
    location      = "s3://${aws_s3_bucket.s3sec_access_logs.id}/"
    input_format  = "org.apache.hadoop.mapred.TextInputFormat"
    output_format = "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat"

    ser_de_info {
      serialization_library = "org.apache.hadoop.hive.serde2.RegexSerDe"
      parameters = {
        "input.regex" = "([^ ]*) ([^ ]*) \\[(.*?)\\] ([^ ]*) ([^ ]*) ([^ ]*) ([^ ]*) ([^ ]*) (\"[^\"]*\"|-) (-|[0-9]*) ([^ ]*) ([^ ]*) ([^ ]*) ([^ ]*) ([^ ]*) ([^ ]*) (\"[^\"]*\"|-) ([^ ]*)(?: ([^ ]*) ([^ ]*) ([^ ]*) ([^ ]*) ([^ ]*) ([^ ]*) ([^ ]*) ([^ ]*))?.*$"
      }
    }

    dynamic "columns" {
      for_each = local.s3sec_columns
      content {
        name = columns.value.name
        type = columns.value.type
      }
    }
  }
}

resource "aws_athena_named_query" "s3sec" {
  for_each = fileset("${path.module}/athena", "*.sql")

  name      = "m3-${trimsuffix(each.key, ".sql")}"
  workgroup = var.audit_workgroup_name
  database  = startswith(each.key, "ct_") ? var.audit_database_name : aws_glue_catalog_database.s3sec.name
  query     = file("${path.module}/athena/${each.key}")
}

############################ Optional account-level Access Analyzer
resource "aws_accessanalyzer_analyzer" "s3sec" {
  count         = var.enable_access_analyzer ? 1 : 0
  analyzer_name = "${var.project_name}-member3-s3-external-access"
  type          = "ACCOUNT"
  tags          = local.common_tags
}

############################ Optional read policy for an existing storage role
data "aws_iam_policy_document" "s3sec_read" {
  statement {
    sid       = "ReadS3SecLogsAndEvidence"
    actions   = ["s3:GetObject", "s3:GetObjectVersion", "s3:ListBucket", "s3:GetBucketLocation"]
    resources = [
      aws_s3_bucket.s3sec_access_logs.arn,
      "${aws_s3_bucket.s3sec_access_logs.arn}/*",
      aws_s3_bucket.s3sec_evidence.arn,
      "${aws_s3_bucket.s3sec_evidence.arn}/*",
    ]
  }
  statement {
    sid       = "WriteEvidence"
    actions   = ["s3:PutObject", "s3:PutObjectRetention"]
    resources = ["${aws_s3_bucket.s3sec_evidence.arn}/*"]
  }
  statement {
    sid       = "GlueReadForAthena"
    actions   = ["glue:GetDatabase", "glue:GetDatabases", "glue:GetTable", "glue:GetTables", "glue:GetPartitions"]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "s3sec_read" {
  name   = "${var.project_name}-member3-s3sec-read"
  policy = data.aws_iam_policy_document.s3sec_read.json
  tags   = local.common_tags
}

resource "aws_iam_role_policy_attachment" "s3sec_read" {
  count      = var.storage_role_name == "" ? 0 : 1
  role       = var.storage_role_name
  policy_arn = aws_iam_policy.s3sec_read.arn
}
