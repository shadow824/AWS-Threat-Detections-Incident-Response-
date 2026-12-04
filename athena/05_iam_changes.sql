SELECT
  eventtime,
  useridentity.arn AS actor,
  eventname,
  sourceipaddress,
  requestparameters
FROM audit_logs.cloudtrail_events
WHERE eventsource = 'iam.amazonaws.com'
  AND eventname IN (
    'CreateUser','DeleteUser','CreateAccessKey','DeleteAccessKey',
    'CreateLoginProfile','UpdateLoginProfile','AttachUserPolicy',
    'AttachRolePolicy','PutUserPolicy','PutRolePolicy',
    'CreateRole','DeleteRole','UpdateAssumeRolePolicy'
  )
ORDER BY eventtime DESC
LIMIT 200;
