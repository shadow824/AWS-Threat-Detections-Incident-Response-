import os
import boto3

iam = boto3.client("iam")
sns = boto3.client("sns")
DRY_RUN = os.environ.get("DRY_RUN", "false").lower() == "true"
TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "")


def lambda_handler(event, context):
    detail = event["detail"]
    key = detail["resource"]["accessKeyDetails"]
    key_id = key["accessKeyId"]
    user = key.get("userName", "unknown")
    finding_type = detail.get("type", "unknown")

    if key.get("userType") != "IAMUser":
        print(f"Skipping {key_id}: userType is {key.get('userType')}")
        return {"skipped": True, "access_key": key_id}

    if DRY_RUN:
        print(f"[DRY_RUN] would deactivate {key_id} of {user} for {finding_type}")
        return {"user": user, "access_key": key_id, "dry_run": True}

    iam.update_access_key(UserName=user, AccessKeyId=key_id, Status="Inactive")

    if TOPIC_ARN:
        sns.publish(
            TopicArn=TOPIC_ARN,
            Subject="IR: access key deactivated",
            Message=f"Key {key_id} of user {user} was deactivated.\nFinding: {finding_type}",
        )

    return {"user": user, "access_key": key_id, "deactivated": True}