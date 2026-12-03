# Threat Detection Baseline and MITRE ATT&CK Mapping (Member 5)

## Severity policy

| GuardDuty severity | Level | Response |
|---|---|---|
| 7.0 and above | High | Automated response (EventBridge rule, Lambda) plus SNS alert |
| 4.0 to 6.9 | Medium | Manual investigation in Detective, decide on containment |
| 1.0 to 3.9 | Low | Monitor and review weekly |

The EventBridge rules in isolate_ec2.tf and iam_key.tf trigger on severity 7 or above.
Both Lambdas run with DRY_RUN=true by default (log only, no changes).

## Finding to MITRE ATT&CK mapping

| Finding type | Scenario | Tactic | Technique |
|---|---|---|---|
| UnauthorizedAccess:EC2/SSHBruteForce | Compromised EC2 | Credential Access | T1110 Brute Force |
| Backdoor:EC2/C&CActivity.B!DNS | Compromised EC2 | Command and Control | T1071 Application Layer Protocol |
| CryptoCurrency:EC2/BitcoinTool.B!DNS | Compromised EC2 | Impact | T1496 Resource Hijacking |
| Recon:EC2/PortProbeUnprotectedPort | Compromised EC2 | Reconnaissance | T1595 Active Scanning |
| UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS | Exposed access keys | Credential Access | T1552 Unsecured Credentials |
| UnauthorizedAccess:IAMUser/ConsoleLoginSuccess.B | Exposed access keys | Initial Access | T1078 Valid Accounts |
| Stealth:IAMUser/CloudTrailLoggingDisabled | Exposed access keys | Defense Evasion | T1562 Impair Defenses |
| PrivilegeEscalation:IAMUser/AdministrativeP Permissions | Exposed access keys | Privilege Escalation | T1098 Account Manipulation |

## Notes

- Mappings should be verified against the official GuardDuty finding types documentation before submission.
- Severity of some findings varies with context; the table lists the scenario each one supports.