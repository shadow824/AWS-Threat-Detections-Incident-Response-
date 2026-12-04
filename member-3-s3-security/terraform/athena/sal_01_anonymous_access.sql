-- Anonymous (unauthenticated) successful object reads = likely public exposure in use
SELECT date_parse(substr(requestdatetime, 1, 20), '%d/%b/%Y:%H:%i:%s') AS event_time,
       bucket_name, remoteip, operation, key, httpstatus, bytessent, useragent
FROM s3_access_logs
WHERE requester = '-'
  AND operation LIKE 'REST.GET.OBJECT%'
  AND httpstatus = '200'
ORDER BY event_time DESC
LIMIT 200
