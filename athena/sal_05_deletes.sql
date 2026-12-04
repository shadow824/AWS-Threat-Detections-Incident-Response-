-- Object deletions (data destruction / ransomware-style activity)
SELECT date_parse(substr(requestdatetime, 1, 20), '%d/%b/%Y:%H:%i:%s') AS event_time,
       bucket_name, remoteip, requester, operation, key, httpstatus
FROM s3_access_logs
WHERE operation LIKE '%DELETE%'
ORDER BY event_time DESC
LIMIT 500
