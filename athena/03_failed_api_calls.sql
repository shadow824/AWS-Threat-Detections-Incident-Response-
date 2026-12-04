SELECT
  eventsource,
  eventname,
  useridentity.arn AS principal_arn,
  sourceipaddress,
  errorcode,
  count(*) AS failures
FROM audit_logs.cloudtrail_events
WHERE errorcode IS NOT NULL
  AND year >= date_format(current_date - INTERVAL '30' DAY, '%Y')
GROUP BY 1,2,3,4,5
ORDER BY failures DESC
LIMIT 100;
