SELECT
  from_iso8601_timestamp(eventtime) AS event_timestamp,
  useridentity.arn AS principal_arn,
  eventsource,
  eventname,
  sourceipaddress,
  awsregion,
  errorcode
FROM audit_logs.cloudtrail_events
WHERE year = date_format(current_date, '%Y')
  AND month = date_format(current_date, '%m')
  AND day = date_format(current_date, '%d')
ORDER BY eventtime DESC
LIMIT 100;
