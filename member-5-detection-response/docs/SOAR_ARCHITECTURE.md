# SOAR Architecture

```text
GuardDuty Findings (optional) ─┐
                               ├─> EventBridge ─> Lambda finding handler
Security Hub Findings (optional)┘                     │
Security Hub Custom Action ─> EventBridge ─────────────┘
                                                     │
                                                     v
                                       SSM Automation document
                                                     │
                                                     v
                                  Add incident marker tags to EC2
                                  (non-disruptive; human review)
```

## Cross-member evidence path
- Member 1 CloudTrail / CloudWatch / Athena: identity and API timeline.
- Member 2 Flow Logs / ALB logs: network context.
- Member 3 S3 logs / evidence bucket: data-access analysis and preservation.
- Member 4 Config / Inspector / Macie: compliance, vulnerability, and sensitive-data context.
- Member 5 GuardDuty / Security Hub / Detective: detection and investigation correlation.

The module passes these references through its `member5_detection_response_handoff` output. It does not duplicate the upstream services.
