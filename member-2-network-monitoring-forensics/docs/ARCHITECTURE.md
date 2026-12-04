# Member 2 Architecture — first five tasks

```mermaid
flowchart TD
  VPC[Existing VPC - team supplied ID] --> FL[VPC Flow Logs]
  FL --> CW[CloudWatch Log Group]
  CW --> MF[Rejected Flow Metric Filter]
  MF --> ALARM[CloudWatch Alarm / investigation signal]
  ALB[Existing ALB - team owned resource] -->|access_logs enabled on existing resource| S3[Member 2 private S3 log bucket]
  CW --> FORENSICS[CloudWatch Logs Insights queries]
  S3 --> FORENSICS
  FORENSICS --> REPORT[Network forensic timeline and evidence register]
```

The module does not create a VPC or ALB. Flow Logs stay disabled until the real VPC ID is supplied. ALB access logs stay disabled until the ALB owner adds the documented access_logs configuration to the existing ALB resource.


## Root-owned network dependencies

The root Terraform stack owns the VPC and its two public ALB subnets, Internet Gateway, public route table, ALB security group, and ALB. It passes `aws_vpc.network.id` to this child module as `vpc_id`; this module does not create a second VPC. The ALB consumes `alb_logs_bucket_name` and `alb_logs_prefix` outputs from this module and enables access logs. A fixed-response listener is used because no application or EC2 target is part of the supplied project files.
