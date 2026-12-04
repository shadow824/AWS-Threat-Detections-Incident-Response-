-- Reference equivalent of aws_glue_catalog_table.cloudtrail_events in main.tf.
-- Do not run this manually when Terraform manages the table.
CREATE EXTERNAL TABLE IF NOT EXISTS audit_logs.cloudtrail_events (
  eventversion string,
  useridentity struct<type:string,principalid:string,arn:string,accountid:string,invokedby:string,accesskeyid:string,username:string,sessioncontext:struct<attributes:struct<mfaauthenticated:string,creationdate:string>,sessionissuer:struct<type:string,principalid:string,arn:string,accountid:string,username:string>>>,
  eventtime string, eventsource string, eventname string, awsregion string,
  sourceipaddress string, useragent string, errorcode string, errormessage string,
  requestparameters string, responseelements string, additionaleventdata string,
  requestid string, eventid string,
  resources array<struct<arn:string,accountid:string,type:string>>,
  eventtype string, apiversion string, readonly string, recipientaccountid string,
  serviceeventdetails string, sharedeventid string, vpcendpointid string
)
PARTITIONED BY (region string, year string, month string, day string)
ROW FORMAT SERDE 'org.openx.data.jsonserde.JsonSerDe'
STORED AS INPUTFORMAT 'org.apache.hadoop.mapred.TextInputFormat'
OUTPUTFORMAT 'org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat'
LOCATION 's3://depi-team-5-audit-247106421769-us-east-1/cloudtrail/AWSLogs/247106421769/CloudTrail/'
TBLPROPERTIES (
  'projection.enabled'='true',
  'projection.region.type'='enum',
  'projection.region.values'='us-east-1',
  'projection.year.type'='integer',
  'projection.year.range'='2024,2035',
  'projection.month.type'='integer',
  'projection.month.range'='1,12',
  'projection.month.digits'='2',
  'projection.day.type'='integer',
  'projection.day.range'='1,31',
  'projection.day.digits'='2',
  'storage.location.template'='s3://depi-team-5-audit-247106421769-us-east-1/cloudtrail/AWSLogs/247106421769/CloudTrail/${region}/${year}/${month}/${day}/'
);
