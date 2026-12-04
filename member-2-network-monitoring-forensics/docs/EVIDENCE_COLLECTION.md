# Network Evidence Collection

For each investigation, create an evidence register with:

- Case/reference ID and investigator.
- AWS account ID, region and affected resource IDs (VPC, subnet, ENI, EC2, ALB, security group).
- Source: VPC Flow Logs log group/stream or ALB S3 bucket/key.
- Query/filter used and exact UTC time range.
- Collection timestamp in UTC and collector identity/role.
- Original object key or log stream reference; preserve originals and avoid editing source evidence.
- SHA-256 checksum for exported files where applicable, recorded separately with the collection record.
- Access/transfer history, storage location, retention requirement and approvals.
- Interpretation, known gaps, and whether records are simulated or production evidence.

Restrict evidence access to authorized responders. Do not place credentials, access keys, passwords, or unnecessary personal data in reports. Preserve relevant records under the team's retention and legal requirements.
