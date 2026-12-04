# Network Forensics — CloudWatch Logs Insights queries

These queries are templates for the custom space-delimited VPC Flow Log format configured by Member 2. Run them in CloudWatch Logs Insights against `/aws/vpc/<project-name>/flow-logs` after Flow Logs are active and events have arrived. Set an explicit UTC time range for every investigation. The query output is evidence only after it is collected and recorded using `EVIDENCE_COLLECTION.md`.

## 1. Rejected flows by source and destination

```text
fields @timestamp, @message
| parse @message "* * * * * * * * * * * * * *" as version, account_id, interface_id, srcaddr, dstaddr, srcport, dstport, protocol, packets, bytes, start, end, action, log_status
| filter action = "REJECT"
| stats count(*) as rejected_records by srcaddr, dstaddr, dstport, protocol
| sort rejected_records desc
| limit 50
```

## 2. Rejected flow timeline

```text
fields @timestamp, @message
| parse @message "* * * * * * * * * * * * * *" as version, account_id, interface_id, srcaddr, dstaddr, srcport, dstport, protocol, packets, bytes, start, end, action, log_status
| filter action = "REJECT"
| stats count(*) as rejected_records by bin(5m), srcaddr
| sort @timestamp asc
```

## 3. Accepted traffic to review during scoping

```text
fields @timestamp, @message
| parse @message "* * * * * * * * * * * * * *" as version, account_id, interface_id, srcaddr, dstaddr, srcport, dstport, protocol, packets, bytes, start, end, action, log_status
| filter action = "ACCEPT"
| stats sum(bytes) as total_bytes, sum(packets) as total_packets by srcaddr, dstaddr, dstport, protocol
| sort total_bytes desc
| limit 50
```

## Interpretation cautions

- A `REJECT` record can be caused by expected security-group or network-ACL behavior; it is not by itself proof of malicious activity.
- Flow Logs are network metadata, not packet captures. They do not provide payload contents.
- Correlate with ALB access logs, resource ownership, approved change records, and application context. Preserve the exact UTC range and query text.
- Do not label an IP address malicious based only on a single record or an unverified reputation lookup.
