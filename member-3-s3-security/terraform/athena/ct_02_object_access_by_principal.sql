-- S3 data events grouped by principal and source IP (needs data events enabled on the bucket)
SELECT useridentity.type AS identity_type, useridentity.arn AS principal, sourceipaddress,
       json_extract_scalar(requestparameters, '$.bucketName') AS bucket,
       count(*) AS requests, count_if(errorcode IS NOT NULL) AS errors,
       min(eventtime) AS first_seen, max(eventtime) AS last_seen
FROM cloudtrail_events
WHERE eventsource = 's3.amazonaws.com'
  AND eventname IN ('GetObject', 'HeadObject', 'ListObjects', 'ListObjectsV2')
GROUP BY useridentity.type, useridentity.arn, sourceipaddress, json_extract_scalar(requestparameters, '$.bucketName')
ORDER BY requests DESC
LIMIT 100
