# S3 Incident Response Playbook (Member 3)

Scope: incidents involving S3 buckets and objects. Follows NIST phases: Detect, Triage, Preserve, Contain, Eradicate and Recover, Lessons learned.

## Scenarios covered
| ID | Scenario | Primary detection | MITRE ATT&CK |
|----|----------|-------------------|--------------|
| S3-A | Public bucket exposure | `ct_01`, `sal_01`, `scripts/public_bucket_scan.sh`, Access Analyzer | T1530 Data from Cloud Storage |
| S3-B | Data exfiltration / suspicious access | `sal_02`, `sal_03`, `sal_04`, `ct_02`, `ct_03` | T1619 Cloud Storage Object Discovery, T1530, T1537 Transfer Data to Cloud Account |
| S3-C | Data destruction / tampering | `sal_05`, CloudTrail `DeleteObject*` | T1485 Data Destruction |
| S3-D | Logging disabled or tampered | `ct_01` (`PutBucketLogging`), CloudTrail `StopLogging` | T1562.008 Disable or Modify Cloud Logs |
| S3-E | Compromised credentials used on S3 | `ct_03` (key used from many IPs) | T1078.004 Valid Accounts: Cloud Accounts |

## Severity
- **High**: bucket with sensitive data is public or being downloaded by an unknown party, or data deleted.
- **Medium**: public bucket with non-sensitive data, or probing with no successful reads.
- **Low**: policy drift with no external access observed.

## 1. Detect and triage (15 min target)
1. Identify bucket, actor (ARN / access key / IP), and time window from the alert.
2. Run `ct_04_bucket_timeline` for the bucket. Run `sal_01` and `sal_04` to see whether data was actually read or only exposed.
3. Classify the data in the bucket (owner, sensitivity). Check Macie findings if Member 4 enabled it.
4. Declare severity and open a case ID (`CASE-YYYYMMDD-NN`).

## 2. Preserve evidence (BEFORE containment)
From the project root, run `member-3-s3-security/scripts/collect_evidence.sh <bucket> <log-bucket> <evidence-bucket> <case-id> [trail-arn]`.
It snapshots access logs, bucket configuration, object versions and CloudTrail lookups, hashes everything (SHA-256 manifest), records chain of custody, and uploads to the Object Lock evidence bucket.
If the bucket is being actively drained, contain first and note in the report why preservation was delayed.

## 3. Contain
| Action | Command |
|--------|---------|
| Block all public access | `aws s3api put-public-access-block --bucket B --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true` |
| Remove public policy | `aws s3api delete-bucket-policy --bucket B` (policy is already saved in the evidence copy) |
| Disable a suspect access key | `aws iam update-access-key --user-name U --access-key-id K --status Inactive` |
| Deny all but the IR role | Replace the bucket policy with an explicit Deny for every principal except the IR role ARN |
| Protect against deletion | `aws s3api put-bucket-versioning --bucket B --versioning-configuration Status=Enabled` |
| Re-enable logging if disabled | `aws s3api put-bucket-logging` (target: the central access-log bucket) |

Coordinate with Member 5 for the Security Hub custom action / Lambda that automates the first two rows, and with Member 2 if the source IP also touched EC2 or ELB.

## 4. Eradicate and recover
1. Rotate or delete compromised keys and remove unneeded IAM permissions.
2. Restore deleted or overwritten objects from previous versions.
3. Fix the root cause: account-level Block Public Access, a Config rule for public buckets (Member 4), SCP or IAM guardrails on `PutBucketPolicy` / `PutBucketAcl`.
4. Verify: re-run `member-3-s3-security/scripts/public_bucket_scan.sh` and confirm anonymous reads return 403.

## 5. Lessons learned
Complete the forensics report, update the findings document, and hand the timeline and root cause to Member 5 (Incident Timeline, RCA, MITRE mapping) and Member 4 (RCA).

## Validation
The historical CASE-001 report documents a controlled lab exercise. This integrated package does not include an automated public-exposure simulator; do not make a real bucket public to test this playbook.
