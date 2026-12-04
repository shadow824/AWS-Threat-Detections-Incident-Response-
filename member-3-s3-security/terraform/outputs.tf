output "member3_s3_security_handoff" {
  description = "Member 3 bucket and Athena integration details."
  value = {
    access_log_bucket = aws_s3_bucket.s3sec_access_logs.id
    evidence_bucket   = aws_s3_bucket.s3sec_evidence.id
    simulation_bucket = var.create_simulation_bucket ? aws_s3_bucket.s3sec_sim[0].id : null
    athena_database   = aws_glue_catalog_database.s3sec.name
    athena_table      = aws_glue_catalog_table.s3_access_logs.name
    audit_database    = var.audit_database_name
    audit_workgroup   = var.audit_workgroup_name
    logged_buckets    = local.s3sec_logged_buckets
  }
}

output "access_log_bucket_name" {
  value = aws_s3_bucket.s3sec_access_logs.id
}

output "evidence_bucket_name" {
  value = aws_s3_bucket.s3sec_evidence.id
}
