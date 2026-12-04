-- One access key used for S3 from several IPs = possible key theft
SELECT useridentity.accesskeyid AS access_key, useridentity.arn AS principal,
       count(DISTINCT sourceipaddress) AS distinct_ips, count(*) AS requests
FROM cloudtrail_events
WHERE eventsource = 's3.amazonaws.com'
  AND eventname IN ('GetObject', 'HeadObject', 'ListObjects', 'ListObjectsV2')
  AND useridentity.accesskeyid IS NOT NULL
GROUP BY useridentity.accesskeyid, useridentity.arn
HAVING count(DISTINCT sourceipaddress) >= 3
ORDER BY distinct_ips DESC
