# ALB Access Logs — integrate with the existing ALB

The supplied project ZIP has no `resource "aws_lb"` block. Member 2 therefore creates the private S3 destination and delivery policy, but cannot safely enable logging on an ALB that is not represented in this Terraform configuration. Do not create a second ALB just to satisfy logging.

After the ALB owner identifies the existing ALB resource and confirms it is managed by this same root/state, add this block **inside that existing `resource "aws_lb"` block**:

```hcl
access_logs {
  bucket  = module.member2_network_monitoring.alb_logs_bucket_name
  prefix  = module.member2_network_monitoring.alb_logs_prefix
  enabled = true
}
```

The destination bucket must be in the same AWS Region as the ALB and use SSE-S3. The prefix must not contain `AWSLogs`. AWS documents access logs as disabled by default, so bucket creation alone does not turn them on. See the official [ALB access logging procedure](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/enable-access-logging.html).

## Verify after the ALB change

1. Review `terraform plan` and confirm it updates only the intended existing ALB logging attributes plus expected Member 2 resources.
2. After an approved apply, inspect ALB attributes and confirm `access_logs.s3.enabled=true`, the bucket, and prefix.
3. Check for `ELBAccessLogTestFile` under `alb/AWSLogs/<account-id>/`.
4. After normal application traffic and delivery time, confirm actual `.log.gz` objects arrive under the prefix. The test file is not a real traffic log.

If the ALB is owned by another module/state/team, coordinate the exact change with its owner. Do not import or take over that resource as part of this module.


## Terraform integration in this project

The root stack now creates `aws_lb.network` in two public subnets and enables its `access_logs` block using `module.member2_network_monitoring.alb_logs_bucket_name` and `alb_logs_prefix`. The ALB uses a fixed-response listener; it does not imply an application target exists.
