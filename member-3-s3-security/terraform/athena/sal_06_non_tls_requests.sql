-- Requests made over plain HTTP (no TLS)
-- (tuned in lab: S3 logged INVALID_RELAY_TLS_VERSION, not '-', for the HTTP request)
SELECT date_parse(substr(requestdatetime, 1, 20), '%d/%b/%Y:%H:%i:%s') AS event_time,
       bucket_name, remoteip, requester, operation, key, httpstatus, tlsversion
FROM s3_access_logs
WHERE tlsversion IS NULL OR tlsversion NOT LIKE 'TLSv%'
ORDER BY event_time DESC
LIMIT 200
