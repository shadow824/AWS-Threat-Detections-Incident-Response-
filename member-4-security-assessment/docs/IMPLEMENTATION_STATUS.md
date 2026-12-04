# Member 4 implementation status

| Tracker task | Terraform / documentation foundation | What remains before marking complete |
|---|---|---|
| AWS Config | Reuses the shared root Config recorder | Confirm recorder is recording and delivering snapshots/history |
| Config Recorder | Existing recorder is in root (Member 1); intentionally not duplicated | Verify status in AWS Config console/API |
| AWS Config Rules | 12 managed rules are defined and enabled in the integrated configuration | After apply, confirm evaluations and inspect NON_COMPLIANT results |
| Amazon Inspector | Inspector2 EC2 enablement is on in the integrated configuration | After apply, wait for scan completion and review findings |
| Amazon Macie | Macie account enablement is on in the integrated configuration | After apply, configure classification jobs and review findings |
| AWS Trusted Advisor | Review procedure documented | Check Support plan eligibility, run checks, export evidence |
| Security Compliance Assessment | Assessment template and rule coverage documented | Map actual findings to the team's chosen control baseline and record evidence |
| Vulnerability Assessment | Inspector workflow documented | Run scan and triage real findings |
| Root Cause Analysis | RCA template documented | Complete it for each validated finding/incident |
| Compliance Remediation Automation | Approval-based remediation workflow documented | Select approved controls, implement least-privilege remediation, test in a lab, then obtain approval |

The three Terraform feature flags are enabled in this package. This does not mean the services have been deployed or their findings reviewed. No task is marked fully complete solely because Terraform resources or documentation exist.
