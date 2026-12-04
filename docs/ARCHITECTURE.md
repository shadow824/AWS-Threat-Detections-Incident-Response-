# Audit Logs Architecture

```mermaid
flowchart TD
  A[AWS account API activity] --> B[CloudTrail single-account trail]
  B --> C[S3 audit bucket / cloudtrail]
  B --> D[CloudWatch Logs group]
  E[AWS resources] --> F[AWS Config recorder]
  F --> G[S3 audit bucket / config]
  C --> H[Athena]
  G --> H
  H --> I[S3 athena/results]
```

All services run in one AWS account and the configured `us-east-1` deployment. The CloudTrail trail covers enabled regions in this account; it is not an Organization Trail.
