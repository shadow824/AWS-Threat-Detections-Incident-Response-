# Member 5 Task and Deliverable Coverage

| Excel task | Implementation / evidence | Status after Terraform apply |
|---|---|---|
| Amazon GuardDuty | Optional detector + EventBridge route | Resource only if enabled; findings need verification |
| AWS Security Hub | Optional account + FSBP standard | Resource only if enabled; findings need verification |
| Amazon Detective | Optional behavior graph | Resource only if enabled; graph population/investigation needs verification |
| MITRE ATT&CK Mapping | `MITRE_ATTACK_MAPPING.md` | Documentation baseline; map real findings before claiming incident mapping |
| Threat Detection Baseline | `THREAT_DETECTION_BASELINE.md` | Documented baseline |
| Incident Response Playbooks | `INCIDENT_RESPONSE_PLAYBOOKS.md` | Documented procedures; exercise required |
| Compromised EC2 Scenario | `SCENARIO_TEMPLATES.md` | Synthetic test only; execution evidence pending |
| Exposed IAM Access Keys Scenario | `SCENARIO_TEMPLATES.md` | Synthetic test only; execution evidence pending |
| Amazon EventBridge | Conditional GuardDuty/Security Hub/custom-action rules | Created only for enabled source services |
| AWS Lambda | Finding handler and packaged source | Created by module; invocation needs testing |
| AWS Systems Manager Automation | Non-disruptive incident marker runbook | Created by module; execution needs testing |
| Security Hub Custom Actions | Optional custom action + EventBridge route | Created only when Security Hub enabled |
| SOAR Architecture | `SOAR_ARCHITECTURE.md` | Documented architecture |
| Executive Incident Response Report | `EXECUTIVE_INCIDENT_RESPONSE_REPORT_TEMPLATE.md` | Template; actual incident report requires evidence |

## Excel deliverables
1. GuardDuty Configuration — service enabled and detector settings screenshot.
2. Security Hub Configuration — account, standard, and integrations screenshot.
3. Detective Investigation — graph and investigation evidence (requires enabled Detective and real/sample finding).
4. MITRE ATT&CK Mapping — populated mapping with finding IDs and confidence.
5. Incident Response Playbooks — reviewed playbooks and exercise results.
6. EventBridge/Lambda Automation — rule, target, Lambda logs, SSM execution and tags evidence.
7. SOAR Design — architecture diagram and event/data flow.
8. Final IR Report — completed report tied to a real or explicitly simulated scenario.
