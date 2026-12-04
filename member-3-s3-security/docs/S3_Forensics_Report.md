# S3 Forensics Report (Member 3)

| Field | Value |
|-------|-------|
| Case ID | CASE-001 |
| Analyst | <Abdulrahman Kamal Afia> |
| Bucket | `s3sec-sim-<ACCOUNT_ID>-us-east-1` (simulation bucket, dummy data) |
| Incident window (UTC) | 2026-12-03 21:07:27 to 22:48:55 |
| Severity | High (simulated) |
| Scenario | S3-A Public bucket exposure + S3-B Suspicious access / exfiltration |

## 1. Summary
On 2026-12-03 the simulation bucket was made publicly readable (Block Public Access relaxed at 21:07:49 UTC, public read policy applied at 21:07:52 UTC, both by IAM user `member3-lab`). From 21:11 UTC a single external source (`[REDACTED SOURCE IP]`, the analyst's own public IP in this exercise) read files anonymously, probed for objects, listed the bucket and downloaded 100 MB. The access was visible in S3 server access logs. Evidence was preserved first (CASE-001), then the bucket was contained at 22:48:55 UTC; an anonymous read afterwards returned 403.

## 2. Evidence inventory
| # | Item | Location | Notes |
|---|------|----------|-------|
| 1 | Server access logs | `CASE-001/server_access_logs/` | about 60 log files, first delivered 21:15:28 UTC |
| 2 | Bucket configuration snapshot | `CASE-001/config/` | policy, policy status, ACL, Block Public Access, versioning, logging, encryption, lifecycle, location, tagging |
| 3 | Object version listing | `CASE-001/config/object_versions.json` | |
| 4 | CloudTrail management events (lookup, max 50) | `CASE-001/cloudtrail/lookup_events.json` | |
| 5 | SHA-256 manifest | `CASE-001/MANIFEST.sha256` | one hash per evidence file |
| 6 | Chain of custody record | `CASE-001/chain_of_custody.txt` | |

Evidence location: `s3://s3sec-evidence-<ACCOUNT_ID>-us-east-1/CASE-001/` (versioning on, Object Lock GOVERNANCE, 7-day default retention).

## 3. Collection method and integrity
Collected with `scripts/collect_evidence.sh` on 2026-12-03 between 22:35:30 and 22:43:38 UTC, before containment. Every file is hashed with SHA-256 and listed in `MANIFEST.sha256`.

Manifest SHA-256: `2a2ee9b5451ca9607541736f9da64bdd9ce7652202c3e8c7a05b4f8d158177a8`

To verify: download the case folder, run `sha256sum -c MANIFEST.sha256` inside it, and `sha256sum MANIFEST.sha256` to compare with the manifest hash above.

## 4. Timeline (UTC, 2026-12-03)
| Time | Event | Actor / source | Source of evidence |
|------|-------|----------------|--------------------|
| 21:07:27 | Simulation `expose` phase started, fake data uploaded | `member3-lab` | script output |
| 21:07:49 | `PUT.PUBLIC_ACCESS_BLOCK` (Block Public Access relaxed) | `member3-lab` | access log, `sal_07` |
| 21:07:52 | `PUT.BUCKETPOLICY` (public read policy) | `member3-lab` | access log, `sal_07` |
| 21:11:06 | `attack` phase started: anonymous reads, probing, listing, downloads | `[REDACTED SOURCE IP]` | script output, `sal_01`-`sal_04` |
| 21:13:12 | `GET finance/customers_fake.csv` over plain HTTP, 200 | `[REDACTED SOURCE IP]` | `sal_06` |
| 21:15:28 | First server access log file delivered | S3 | log file name |
| 22:35:30 - 22:43:38 | Evidence collected and uploaded | `member3-lab` | script output, chain of custody |
| 22:48:55 | Containment: Block Public Access re-enabled, policy removed; anonymous read returns 403 | `member3-lab` | script output |

The containment API calls were not yet present in the access logs when queried (delivery delay).

## 5. Analysis
**Exposure.** The bucket was publicly readable from 21:07:52 to 22:48:55 UTC, about 1 hour 41 minutes.

**Access (anonymous requests, one source IP, one bucket).**
| Activity | Count | Query |
|----------|-------|-------|
| Successful object reads | 6 (4 x `backups/backup_fake.bin` at 25 MB, 2 x `finance/customers_fake.csv`) | `sal_01`, `sal_04` |
| Data transferred | 100.0 MB | `sal_04` |
| Denied requests (401/403) | 91 | `sal_02` |
| List requests | 57 | `sal_03` |
| Requests without TLS | 1 | `sal_06` |

The simulation script generated 5 large downloads, 60 list calls and about 40 object guesses, so most, but not all, activity was captured at the time of analysis.

**Indicators of compromise (simulation).**
- Source IP: `[REDACTED SOURCE IP]`
- Requester: anonymous (`-`)
- Keys read: `finance/customers_fake.csv`, `backups/backup_fake.bin`
- Pattern: guessed object names (403), bucket listing, repeated large download of the backup file

**MITRE ATT&CK.** T1530 Data from Cloud Storage, T1619 Cloud Storage Object Discovery.

**Attribution limits.** Anonymous requests carry no identity, only the source IP. CloudTrail S3 data events were not enabled in this lab, so correlation with principals and keys (`ct_*` queries) was not possible.

## 6. Root cause
The public exposure was an intentional misconfiguration for the exercise. Conditions that would allow it in a real environment:
1. No account-level Block Public Access (finding S3-F01).
2. An identity allowed to change bucket policy and Block Public Access without a guardrail or alert (S3-F02).
3. No `aws:SecureTransport` condition on the bucket (S3-F06) and no versioning (S3-F07).

## 7. Actions taken and recommendations
| Action | Owner | Status |
|--------|-------|--------|
| Preserve evidence before containment (CASE-001) | Member 3 | Done, 22:43 UTC |
| Re-enable Block Public Access, remove public policy | Member 3 | Done 22:48 UTC, verified (403 and scan) |
| Enable account-level Block Public Access | Team | Recommended |
| Alert on policy / Block Public Access changes and on anonymous bulk reads | Members 4 and 5 | Recommended |
| Enable CloudTrail S3 data events for sensitive buckets | Member 1 | Recommended |
| Enable versioning and TLS-only policy on data buckets | Team | Recommended |

## 8. Chain of custody
| Date (UTC) | Handled by | Action | Integrity check |
|------------|-----------|--------|-----------------|
| 2026-12-03 22:35:30 - 22:43:38 | IAM user `member3-lab` (analyst workstation) | Collected logs, configuration snapshot and CloudTrail lookup; generated manifest; uploaded to the evidence bucket | Manifest SHA-256 above |
| 2026-12-04 | `member3-lab` | Analyzed the logs through Athena (evidence copies not modified) | Evidence files under Object Lock |

## 9. Limitations
- S3 server access logs are best effort: delivery was delayed (first file 8 minutes after exposure, more files for hours) and some requests were still missing at analysis time.
- CloudTrail S3 data events and CloudTrail log-file validation were not part of this lab, so CloudTrail record integrity and principal-level activity were not assessed.
- The CloudTrail lookup in the evidence set is limited to 50 management events.
- The source IP is the analyst's own address; no real attacker or sensitive data was involved.


> **Integration note:** CASE-001 is a historical controlled lab exercise using dummy data, not evidence that this integrated child module has been deployed or tested in the current shared AWS account. The source address has been redacted. CloudTrail S3 data events were not enabled during that exercise.
