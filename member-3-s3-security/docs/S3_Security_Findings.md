# S3 Security Findings (Member 3)

| Field | Value |
|-------|-------|
| Assessment | Controlled S3 exposure simulation (CASE-001) |
| Environment | Personal lab account, simulation bucket `s3sec-sim-<ACCOUNT_ID>-us-east-1` (dummy data only) |
| Data sources | S3 server access logs (Athena table `s3_security.s3_access_logs`), bucket configuration snapshot, `public_bucket_scan.sh` |
| Queries run | 2026-12-04 (UTC), workgroup `m3-workgroup` (historical lab configuration) |
| Not available in this lab | CloudTrail S3 data events were not enabled during the historical exercise; the integrated `ct_*` queries use Member 1's existing `audit_logs.cloudtrail_events` table and require the optional data-event selector to be configured |

## 1. Summary
A bucket was deliberately made public (21:07 UTC) and then accessed anonymously from a single source IP: 6 successful downloads totalling 100 MB, 91 denied requests and 57 listing attempts, plus one request over plain HTTP. The bucket was contained at 22:48 UTC and verified closed. Server access logs captured most of the activity, but with delay and some gaps (finding S3-F09).

## 2. Monitoring coverage
| Control | Result |
|---------|--------|
| Server access logging on the monitored bucket | Enabled, delivering to the central log bucket |
| Athena table over the logs | Working (regex SerDe, 26 columns) |
| Queries deployed | 11 saved queries (`sal_01`-`sal_07`, `ct_01`-`ct_04`); `sal_*` executed, historical `ct_*` queries were not run because data events were not enabled |
| Public bucket discovery | `public_bucket_scan.sh`; after containment no public bucket found |
| CloudTrail S3 data events | Not available in this lab |

## 3. Findings register
Counts are as of the query run and may still grow if late log files arrive.

| ID | Finding | Severity | Evidence | Recommendation | Status |
|----|---------|----------|----------|----------------|--------|
| S3-F01 | No account-level Block Public Access configured | Medium | `public_bucket_scan.sh`: "(none configured)" | Enable all four settings at account level | Open |
| S3-F02 | Bucket made public via policy (`Principal: *`, `s3:GetObject`) after Block Public Access was disabled | High | `sal_07`: `PUT.PUBLIC_ACCESS_BLOCK` 21:07:49 and `PUT.BUCKETPOLICY` 21:07:52 UTC by IAM user `member3-lab` | SCP / IAM guardrail on `PutBucketPolicy`, `PutBucketAcl`, `PutBucketPublicAccessBlock`; alert on these events | Confirmed (simulated) |
| S3-F03 | Anonymous successful reads of sensitive-looking keys (`finance/`, `backups/`) | High | `sal_01`: 200 responses to `[REDACTED SOURCE IP]` for `finance/customers_fake.csv` and `backups/backup_fake.bin` | Remove public access, classify data, alert on `requester = '-'` reads | Confirmed |
| S3-F04 | Enumeration / probing by one source | Medium | `sal_02`: 91 denied (401/403) requests; `sal_03`: 57 list requests; one IP, one bucket | Alert on bursts of 403 and repeated list calls per source IP | Confirmed |
| S3-F05 | Bulk download | High | `sal_04`: 6 successful GETs, 100.0 MB (4 x 25 MB backup file) by one IP | Alert on large anonymous transfers; consider request-rate limits via CloudFront/WAF | Confirmed |
| S3-F06 | Request over plain HTTP accepted | Low | `sal_06`: 1 request at 21:13:12 UTC (`tlsversion = INVALID_RELAY_TLS_VERSION`), `GET finance/customers_fake.csv` | Add `aws:SecureTransport = false` deny to data bucket policies | Confirmed |
| S3-F07 | Monitored bucket has no versioning and no lifecycle configuration | Medium | `config/get-bucket-versioning.json` empty, lifecycle call returned an error (no configuration) | Enable versioning (and MFA delete where feasible) so deletes/overwrites are recoverable | Open |
| S3-F08 | Access key used from several IPs | n/a | `ct_03` requires CloudTrail data events | Run once Member 1's trail covers the bucket | Not assessed |
| S3-F09 | Detection gap: access-log delivery is delayed and incomplete | Medium | First log file for the event window arrived 21:15 UTC; in the first checks only a fraction of the activity was queryable and counts kept rising for hours (e.g. downloads: 3, then 4 of 5 generated) | Use CloudTrail data events on sensitive buckets for near real-time detection; treat access logs as a secondary/forensic source | Confirmed |

Severity scale: High / Medium / Low as defined in the IR playbook.

## 4. Controls validated
| Control | Result |
|---------|--------|
| Containment (re-enable Block Public Access, remove policy) | Anonymous read returned 403 right after (22:48:55 UTC); scan shows all four settings on and no public policy or ACL grants for every bucket |
| Evidence bucket | Object Lock (GOVERNANCE, 7 days) and versioning enabled; evidence for CASE-001 uploaded |
| Log, evidence and Athena-result buckets | Block Public Access enabled on all three |

## 5. Detection baseline contribution (for the shared baseline)
| Detection | Query | Threshold used | Lab observation |
|-----------|-------|----------------|-----------------|
| Anonymous object reads | `sal_01` | any | 6 reads |
| Denied-request bursts | `sal_02` | 20 per hour per IP (lab ran totals per IP) | 91 total from one IP |
| Listing / enumeration | `sal_03` | 50 list requests | 57 |
| Large download | `sal_04` | 50 MB (was 100 MB) | 100 MB |
| Plain HTTP | `sal_06` | `tlsversion NOT LIKE 'TLSv%'` | 1 request |
| Exposure changes | `sal_07` | any | 2 changes seen |

Tuning notes from the lab:
1. `sal_04` originally used `> 100 MB`; the observed total was exactly 100 MB, so it would have returned nothing. Changed to `>= 50 MB`.
2. `sal_06` originally matched `tlsversion = '-'`; S3 logged `INVALID_RELAY_TLS_VERSION`, so the filter missed it. Changed to `NOT LIKE 'TLSv%'`.
3. The hourly grouping in `sal_02` can hide a burst spread over several hours; review the threshold against a normal-traffic baseline.

## 6. Handoff
- Member 5: timeline and MITRE mapping are in the IR playbook and the forensics report.
- Member 4: root-cause inputs S3-F01, S3-F02, S3-F06, S3-F07 (candidate Config rules: `s3-account-level-public-access-blocks`, `s3-bucket-public-read-prohibited`, `s3-bucket-ssl-requests-only`, `s3-bucket-versioning-enabled`).
- Member 1: add the monitored buckets to `cloudtrail_data_event_buckets` (see S3-F09).


> **Integration note:** This is a historical lab findings report. It is not a current deployment verification. In the integrated Terraform, `ct_*` saved queries use Member 1's existing `audit_logs.cloudtrail_events` table and shared `depi-team-5-audit` workgroup. The integrated Terraform does not enable CloudTrail S3 data events unless explicitly configured.
