-- Bursts of 401/403 from one IP = probing / key guessing
SELECT remoteip, bucket_name,
       date_trunc('hour', date_parse(substr(requestdatetime, 1, 20), '%d/%b/%Y:%H:%i:%s')) AS hour,
       count(*) AS denied_requests
FROM s3_access_logs
WHERE httpstatus IN ('401', '403')
GROUP BY remoteip, bucket_name, date_trunc('hour', date_parse(substr(requestdatetime, 1, 20), '%d/%b/%Y:%H:%i:%s'))
HAVING count(*) >= 20
ORDER BY denied_requests DESC
