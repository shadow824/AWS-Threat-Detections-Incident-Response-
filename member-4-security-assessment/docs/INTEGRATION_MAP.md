# Member 4 integration map

| Existing component | Owner | Member 4 use | New resource created? |
|---|---|---|---|
| AWS provider and S3 backend | Shared root | Uses inherited provider/state | No |
| AWS Config recorder and delivery channel | Root / Member 1 | Config managed rules evaluate recorded resources | No duplicate |
| CloudTrail trail and `audit_logs.cloudtrail_events` | Root / Member 1 | Saved queries inspect Config, Inspector, Macie and security configuration API activity | No duplicate |
| Athena workgroup `depi-team-5-audit` | Root / Member 1 | Hosts Member 4 saved queries | No duplicate |
| VPC and ALB / Flow Logs | Member 2 | Rule coverage includes EC2/network configuration; no network resources changed | No |
| S3 logging/evidence and S3 analysis | Member 3 | Rule coverage includes S3 posture; no S3 resources changed | No |
| GuardDuty, Security Hub, Detective, EventBridge, Lambda response | Member 5 scope | Not included in this module | No |

The module call depends on the root Config recorder status resource. AWS Config rules
require an existing recorder, so this explicit dependency prevents a creation race.
