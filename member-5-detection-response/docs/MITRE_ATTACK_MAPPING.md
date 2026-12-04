# MITRE ATT&CK Mapping — Detection Baseline

This is a defensive mapping guide, not a claim that the techniques were observed in the account. Populate observed evidence, timestamps, finding IDs, and confidence only after reviewing real findings.

| Scenario / signal | ATT&CK tactic | Technique family | Defensive evidence |
|---|---|---|---|
| Unusual EC2 behavior or unexpected network activity | Discovery / Command and Control | Network Service Discovery / Application Layer Protocol (context-dependent) | GuardDuty finding, VPC Flow Logs, CloudTrail identity and API history |
| Unusual API activity by an IAM principal | Credential Access / Discovery | Valid Accounts (T1078) | CloudTrail principal, source IP, user agent, event sequence; correlate with GuardDuty |
| Public or unexpected S3 access | Collection / Exfiltration | Data from Cloud Storage Object (T1530) | Member 3 S3 access logs, CloudTrail S3 data events if configured, Macie findings |
| Security configuration weakened | Defense Evasion | Impair Defenses (T1562) | CloudTrail changes, Config non-compliance, Security Hub controls |
| Unexpected EC2 instance changes | Persistence / Defense Evasion | Modify Cloud Compute Infrastructure (T1578) | CloudTrail, Config timeline, Inspector context, GuardDuty |

Do not assign a technique from a single generic alert without corroborating evidence. Record the exact ATT&CK version and technique ID in the final report when the mapping is confirmed.
