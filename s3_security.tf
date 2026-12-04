############################################################
# Member 3 - S3 Security & Data Analytics
# - Centralized S3 server access log bucket
# - Evidence bucket (Object Lock) for S3 forensics
# - Server access logging on monitored buckets
# - Glue/Athena database + table + named queries
############################################################

locals {
  s3sec_log_bucket      = "s3sec-access-logs-${var.account_id}-${var.region}"
  s3sec_evidence_bucket = "s3sec-evidence-${var.account_id}-${var.region}"
  s3sec_sim_bucket      = "s3sec-sim-${var.account_id}-${var.region}"
  s3sec_logged_buckets  = concat(var.monitored_buckets, var.create_simulation_bucket ? [local.s3sec_sim_bucket] : [])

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
}

############################ Centralized access-log bucket
# NOTE: server access log delivery supports SSE-S3 only (not SSE-KMS),
# so this cannot be Member 1's KMS-encrypted central audit bucket.
resource "aws_s3_bucket" "s3sec_access_logs" {
  bucket = local.s3sec_log_bucket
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

resource "aws_s3_bucket_policy" "s3sec_access_logs" {
  bucket     = aws_s3_bucket.s3sec_access_logs.id
  depends_on = [aws_s3_bucket_public_access_block.s3sec_access_logs]
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AllowS3ServerAccessLogDelivery"
        Effect    = "Allow"
        Principal = { Service = "logging.s3.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.s3sec_access_logs.arn}/*"
        Condition = {
          StringEquals = { "aws:SourceAccount" = var.account_id }
          ArnLike      = { "aws:SourceArn" = "arn:aws:s3:::*" }
        }
      },
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.s3sec_access_logs.arn, "${aws_s3_bucket.s3sec_access_logs.arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      }
    ]
  })
}

############################ Evidence bucket (immutable)
resource "aws_s3_bucket" "s3sec_evidence" {
  bucket              = local.s3sec_evidence_bucket
  object_lock_enabled = true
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

resource "aws_s3_bucket_policy" "s3sec_evidence" {
  bucket     = aws_s3_bucket.s3sec_evidence.id
  depends_on = [aws_s3_bucket_public_access_block.s3sec_evidence]
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.s3sec_evidence.arn, "${aws_s3_bucket.s3sec_evidence.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
}

############################ Simulation bucket (dummy data only)
resource "aws_s3_bucket" "s3sec_sim" {
  count         = var.create_simulation_bucket ? 1 : 0
  bucket        = local.s3sec_sim_bucket
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "s3sec_sim" {
  count                   = var.create_simulation_bucket ? 1 : 0
  bucket                  = aws_s3_bucket.s3sec_sim[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
  # The simulation script flips these off on purpose. Re-running apply restores them.
}

############################ Server access logging on monitored buckets
# If a monitored bucket is also managed by Terraform elsewhere, manage its logging
# in only one place to avoid a perpetual diff.
resource "aws_s3_bucket_logging" "s3sec_monitored" {
  for_each = toset(local.s3sec_logged_buckets)

  bucket        = each.value
  target_bucket = aws_s3_bucket.s3sec_access_logs.id
  target_prefix = "${each.value}/"

  depends_on = [aws_s3_bucket.s3sec_sim, aws_s3_bucket_policy.s3sec_access_logs]
}

############################ Athena / Glue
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

# One saved query per file in ./athena.
# ct_* run in Member 1's database (aws_athena_database.audit), sal_* in this module's database.
# Referencing the workgroup resource (not a string) makes Terraform create it first.
resource "aws_athena_named_query" "s3sec" {
  for_each = fileset("${path.module}/athena", "*.sql")

  name      = "m3-${trimsuffix(each.key, ".sql")}"
  workgroup = aws_athena_workgroup.audit.name
  database  = startswith(each.key, "ct_") ? aws_athena_database.audit.name : aws_glue_catalog_database.s3sec.name
  query     = file("${path.module}/athena/${each.key}")
}

############################ Optional: Access Analyzer + read access for the storage role
resource "aws_accessanalyzer_analyzer" "s3sec" {
  count         = var.enable_access_analyzer ? 1 : 0
  analyzer_name = "member3-s3-external-access"
  type          = "ACCOUNT"
}

data "aws_iam_policy_document" "s3sec_read" {
  statement {
    sid     = "ReadS3SecLogsAndEvidence"
    actions = ["s3:GetObject", "s3:GetObjectVersion", "s3:ListBucket", "s3:GetBucketLocation"]
    resources = [
      aws_s3_bucket.s3sec_access_logs.arn, "${aws_s3_bucket.s3sec_access_logs.arn}/*",
      aws_s3_bucket.s3sec_evidence.arn, "${aws_s3_bucket.s3sec_evidence.arn}/*",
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
  name   = "member3-s3sec-read-${var.environment}"
  policy = data.aws_iam_policy_document.s3sec_read.json
}

resource "aws_iam_role_policy_attachment" "s3sec_read" {
  count      = var.storage_role_name == "" ? 0 : 1
  role       = var.storage_role_name
  policy_arn = aws_iam_policy.s3sec_read.arn
}

############################ Outputs
output "member3_s3_security_handoff" {
  value = {
    access_log_bucket = aws_s3_bucket.s3sec_access_logs.id
    evidence_bucket   = aws_s3_bucket.s3sec_evidence.id
    simulation_bucket = var.create_simulation_bucket ? local.s3sec_sim_bucket : null
    athena_database   = aws_glue_catalog_database.s3sec.name
    athena_table      = aws_glue_catalog_table.s3_access_logs.name
    logged_buckets    = local.s3sec_logged_buckets
  }
}
