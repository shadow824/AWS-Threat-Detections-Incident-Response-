# Network Incident Response Procedure

1. **Triage:** record alert name, account, region, detection time (UTC), reporter and affected resource IDs.
2. **Validate:** review relevant VPC Flow Log records and ALB access logs; distinguish `ACCEPT`/`REJECT`, identify time window and affected source/destination pairs. Do not conclude malicious activity from a single rejected flow.
3. **Scope:** identify affected VPC, subnet, ENI, instance, load balancer, security groups and related application owner. Preserve original timestamps and time zone.
4. **Escalate:** notify the project lead and resource owner. Classify severity using business impact and confidence, not only event volume.
5. **Contain with approval:** use the organization's approved change process to apply a narrow security-group restriction or other approved control. Do not automatically detach interfaces, stop instances, or replace security groups.
6. **Verify:** confirm the approved control is active and service impact is understood. Monitor for recurrence.
7. **Recover:** restore only approved connectivity, validate application health, and obtain owner sign-off.
8. **Close:** document root cause, evidence references, actions, approvals, impact, lessons learned and follow-up owners.
