-- Incident timeline for one bucket. Replace the bucket name before running.
-- Management events and S3 object data events share Member 1's existing table.
SELECT eventtime, eventname, useridentity.arn AS actor, sourceipaddress,
       errorcode, eventsource
FROM cloudtrail_events
WHERE eventsource = 's3.amazonaws.com'
  AND json_extract_scalar(requestparameters, '$.bucketName') = 'REPLACE_WITH_BUCKET_NAME'
ORDER BY eventtime
LIMIT 1000
