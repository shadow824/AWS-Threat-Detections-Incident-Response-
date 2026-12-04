-- Repeated bucket listing = object discovery
SELECT remoteip, requester, bucket_name, count(*) AS list_requests,
       min(date_parse(substr(requestdatetime, 1, 20), '%d/%b/%Y:%H:%i:%s')) AS first_seen,
       max(date_parse(substr(requestdatetime, 1, 20), '%d/%b/%Y:%H:%i:%s')) AS last_seen
FROM s3_access_logs
WHERE operation LIKE 'REST.GET.BUCKET%'
GROUP BY remoteip, requester, bucket_name
HAVING count(*) >= 50
ORDER BY list_requests DESC
