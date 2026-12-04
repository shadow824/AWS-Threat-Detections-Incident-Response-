############################################################
# Member 4 - Security Assessment (child module)
# Reuses Member 1's AWS Config recorder, audit Glue database,
# and Athena workgroup. Does not create a backend/provider,
# duplicate Config recorder, CloudTrail, or Security Hub.
############################################################

data "aws_caller_identity" "current" {}

locals {
  common_tags = {
    Component = "SecurityAssessment"
    Member    = "member-4-security-assessment"
  }

  managed_config_rules = {
    s3_public_read = "S3_BUCKET_PUBLIC_READ_PROHIBITED"
    s3_public_write = "S3_BUCKET_PUBLIC_WRITE_PROHIBITED"
    s3_encryption = "S3_BUCKET_SERVER_SIDE_ENCRYPTION_ENABLED"
    s3_ssl_only = "S3_BUCKET_SSL_REQUESTS_ONLY"
    iam_root_access_key = "IAM_ROOT_ACCESS_KEY_CHECK"
    iam_user_mfa = "IAM_USER_MFA_ENABLED"
    encrypted_ebs_volumes = "ENCRYPTED_VOLUMES"
    restricted_ingress = "RESTRICTED_INCOMING_TRAFFIC"
    default_sg_closed = "VPC_DEFAULT_SECURITY_GROUP_CLOSED"
    ec2_no_public_ip = "EC2_INSTANCE_NO_PUBLIC_IP"
    cloudtrail_enabled = "CLOUD_TRAIL_ENABLED"
    cloudtrail_validation = "CLOUD_TRAIL_LOG_FILE_VALIDATION_ENABLED"
  }
}

resource "aws_config_config_rule" "managed" {
  for_each = var.enable_config_rules ? local.managed_config_rules : {}

  name = "${var.project_name}-${each.key}"
  source {
    owner             = "AWS"
    source_identifier = each.value
  }

  tags = local.common_tags
}

# Optional usage-based assessment services. Enabled by default in the integrated
# root configuration; review pricing and obtain account-owner approval before apply.
resource "aws_inspector2_enabler" "this" {
  count          = var.enable_inspector ? 1 : 0
  account_ids    = [data.aws_caller_identity.current.account_id]
  resource_types = var.inspector_resource_types
}

resource "aws_macie2_account" "this" {
  count                          = var.enable_macie ? 1 : 0
  finding_publishing_frequency   = var.macie_finding_publishing_frequency
  status                         = "ENABLED"
}

# Saved queries use Member 1's existing CloudTrail Glue table and Athena workgroup.
# Creating a named query does not execute it or assert that findings exist.
resource "aws_athena_named_query" "config_api_activity" {
  name      = "${var.project_name}-m4-config-api-activity"
  database  = var.audit_database_name
  workgroup = var.audit_workgroup_name
  query = <<-SQL
    SELECT eventtime, eventname, useridentity.arn AS actor_arn,
           sourceipaddress, errorcode, requestparameters
    FROM cloudtrail_events
    WHERE eventsource = 'config.amazonaws.com'
    ORDER BY eventtime DESC
    LIMIT 500;
  SQL
}

resource "aws_athena_named_query" "inspector_macie_api_activity" {
  name      = "${var.project_name}-m4-inspector-macie-activity"
  database  = var.audit_database_name
  workgroup = var.audit_workgroup_name
  query = <<-SQL
    SELECT eventtime, eventsource, eventname, useridentity.arn AS actor_arn,
           sourceipaddress, errorcode, requestparameters
    FROM cloudtrail_events
    WHERE eventsource IN ('inspector2.amazonaws.com', 'macie2.amazonaws.com')
    ORDER BY eventtime DESC
    LIMIT 500;
  SQL
}

resource "aws_athena_named_query" "security_configuration_changes" {
  name      = "${var.project_name}-m4-security-configuration-changes"
  database  = var.audit_database_name
  workgroup = var.audit_workgroup_name
  query = <<-SQL
    SELECT eventtime, eventsource, eventname, useridentity.arn AS actor_arn,
           sourceipaddress, errorcode, requestparameters
    FROM cloudtrail_events
    WHERE (eventsource = 'iam.amazonaws.com'
           AND eventname IN ('CreatePolicy', 'CreatePolicyVersion', 'SetDefaultPolicyVersion',
                             'AttachRolePolicy', 'AttachUserPolicy', 'PutRolePolicy', 'PutUserPolicy',
                             'CreateAccessKey', 'UpdateAccessKey'))
       OR (eventsource = 'ec2.amazonaws.com'
           AND eventname IN ('AuthorizeSecurityGroupIngress', 'AuthorizeSecurityGroupEgress',
                             'RunInstances', 'ModifyInstanceAttribute'))
       OR (eventsource = 's3.amazonaws.com'
           AND eventname IN ('PutBucketPolicy', 'PutBucketAcl', 'PutBucketPublicAccessBlock',
                             'PutEncryptionConfiguration', 'PutBucketVersioning'))
    ORDER BY eventtime DESC
    LIMIT 1000;
  SQL
}

resource "aws_athena_named_query" "failed_security_api_calls" {
  name      = "${var.project_name}-m4-failed-security-api-calls"
  database  = var.audit_database_name
  workgroup = var.audit_workgroup_name
  query = <<-SQL
    SELECT eventtime, eventsource, eventname, useridentity.arn AS actor_arn,
           sourceipaddress, errorcode, errormessage
    FROM cloudtrail_events
    WHERE errorcode IS NOT NULL
      AND eventsource IN ('iam.amazonaws.com', 'config.amazonaws.com',
                          'inspector2.amazonaws.com', 'macie2.amazonaws.com',
                          'ec2.amazonaws.com', 's3.amazonaws.com')
    ORDER BY eventtime DESC
    LIMIT 1000;
  SQL
}
