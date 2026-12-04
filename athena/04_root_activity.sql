SELECT
  eventtime,
  eventsource,
  eventname,
  sourceipaddress,
  useragent,
  awsregion,
  errorcode
FROM audit_logs.cloudtrail_events
WHERE useridentity.type = 'Root'
ORDER BY eventtime DESC
LIMIT 200;
