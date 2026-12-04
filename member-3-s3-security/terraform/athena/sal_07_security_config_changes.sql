-- Bucket exposure changes seen in the access logs (policy / Block Public Access)
SELECT date_parse(substr(requestdatetime, 1, 20), '%d/%b/%Y:%H:%i:%s') AS event_time,
       bucket_name, operation, requester, remoteip, httpstatus
FROM s3_access_logs
WHERE operation IN ('REST.PUT.BUCKETPOLICY', 'REST.DELETE.BUCKETPOLICY',
                    'REST.PUT.PUBLIC_ACCESS_BLOCK', 'REST.DELETE.PUBLIC_ACCESS_BLOCK',
                    'REST.PUT.ACL')
ORDER BY event_time
