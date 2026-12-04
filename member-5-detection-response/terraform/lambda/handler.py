import json
import os
import boto3

ssm = boto3.client("ssm")
DOCUMENT_NAME = os.environ.get("AUTOMATION_DOCUMENT_NAME", "")
AUTOMATION_ROLE_ARN = os.environ.get("AUTOMATION_ROLE_ARN", "")
ENABLE_AUTOMATION = os.environ.get("ENABLE_AUTOMATION", "true").lower() == "true"

def _extract_instance_ids(event):
    ids = set()
    detail = event.get("detail", {}) or {}
    # GuardDuty Finding shape
    instance_id = detail.get("resource", {}).get("instanceDetails", {}).get("instanceId")
    if isinstance(instance_id, str) and instance_id.startswith("i-"):
        ids.add(instance_id)
    # Security Hub ASFF shape
    findings = detail.get("findings", [])
    if isinstance(findings, dict):
        findings = [findings]
    for finding in findings:
        for resource in finding.get("Resources", []) or []:
            if resource.get("Type") == "AwsEc2Instance":
                rid = resource.get("Id", "")
                if ":instance/" in rid:
                    ids.add(rid.split(":instance/", 1)[1])
                elif rid.startswith("i-"):
                    ids.add(rid)
    return sorted(x for x in ids if x.startswith("i-"))

def lambda_handler(event, context):
    print(json.dumps({"message": "Security event received", "source": event.get("source"), "detail_type": event.get("detail-type")}))
    instance_ids = _extract_instance_ids(event)
    started = []
    if not ENABLE_AUTOMATION:
        return {"statusCode": 200, "body": json.dumps({"automation_started": [], "note": "Automatic tagging is disabled; event was logged only."})}
    if not DOCUMENT_NAME or not AUTOMATION_ROLE_ARN:
        raise RuntimeError("Automation document name or role ARN is missing")
    for instance_id in instance_ids:
        response = ssm.start_automation_execution(
            DocumentName=DOCUMENT_NAME,
            Parameters={
                "AutomationAssumeRole": [AUTOMATION_ROLE_ARN],
                "InstanceId": [instance_id],
            },
        )
        started.append({"instance_id": instance_id, "automation_execution_id": response["AutomationExecutionId"]})
    print(json.dumps({"automation_started": started, "note": "Only incident tags are applied; no instance isolation or shutdown is performed."}))
    return {"statusCode": 200, "body": json.dumps({"automation_started": started})}
