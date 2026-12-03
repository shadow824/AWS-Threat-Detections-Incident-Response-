# SOAR Architecture (Member 5)

GuardDuty findings are routed by EventBridge to Lambda functions that contain the incident automatically. Dashed boxes are planned and not built yet.

```mermaid
flowchart LR
  LOGS["CloudTrail and VPC Flow Logs (Members 1 and 2)"] --> DET["Amazon Detective"]
  GD["Amazon GuardDuty"] --> SH["AWS Security Hub"]
  GD --> DET

  GD -->|"EC2 finding, severity 7+"| EB1["EventBridge: ir-guardduty-ec2-high-severity"]
  GD -->|"AccessKey finding, severity 7+"| EB2["EventBridge: ir-guardduty-accesskey-high-severity"]

  EB1 --> L1["Lambda: ir-isolate-ec2"]
  EB2 --> L2["Lambda: ir-deactivate-key"]

  L1 --> A1["Isolation SG, EBS snapshots, tag Quarantined"]
  L2 --> A2["IAM access key set to Inactive"]
  L2 --> SNS["SNS topic: ir-alerts"]

  SH -.-> CA["Security Hub custom action (planned)"]
  CA -.-> SSM["SSM runbook (planned)"]
  SSM -.-> A1

  style CA stroke-dasharray: 5 5
  style SSM stroke-dasharray: 5 5
```

## Notes

- Both Lambdas run with DRY_RUN=true by default (log only, no changes).
- Only ir-deactivate-key publishes to SNS. The EC2 isolation Lambda does not send an alert yet.
- Detective is used for analysis and is not part of the automated path.