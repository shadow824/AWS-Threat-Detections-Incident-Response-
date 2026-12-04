-- Who changed bucket policy / ACL / Block Public Access, and from where
-- Runs in Member 1's audit DB. Add a partition/time filter if the table is partitioned.
SELECT eventtime, eventname, useridentity.arn AS actor, sourceipaddress,
       json_extract_scalar(requestparameters, '$.bucketName') AS bucket, errorcode
FROM cloudtrail_management
WHERE eventsource = 's3.amazonaws.com'
  AND eventname IN ('PutBucketPolicy', 'DeleteBucketPolicy', 'PutBucketAcl',
                    'PutBucketPublicAccessBlock', 'DeleteBucketPublicAccessBlock',
                    'PutAccountPublicAccessBlock', 'DeleteAccountPublicAccessBlock',
                    'PutBucketLogging')
ORDER BY eventtime DESC
LIMIT 200
