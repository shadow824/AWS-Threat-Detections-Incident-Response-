-- Incident timeline for one bucket. Replace <BUCKET_NAME> before running.
SELECT eventtime, eventname, useridentity.arn AS actor, sourceipaddress, errorcode
FROM (
  SELECT eventtime, eventname, useridentity, sourceipaddress, errorcode, requestparameters FROM cloudtrail_management WHERE eventsource = 's3.amazonaws.com'
  UNION ALL
  SELECT eventtime, eventname, useridentity, sourceipaddress, errorcode, requestparameters FROM cloudtrail_s3_data
)
WHERE json_extract_scalar(requestparameters, '$.bucketName') = '<BUCKET_NAME>'
ORDER BY eventtime
LIMIT 1000
