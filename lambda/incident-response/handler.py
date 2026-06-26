"""
Automated Incident Response Lambda
Triggered by EventBridge on GuardDuty HIGH/CRITICAL findings.
Routes to the correct playbook based on finding type.
"""
import json
import logging
import os
import boto3
from datetime import datetime, timezone

logger = logging.getLogger()
logger.setLevel(logging.INFO)

ec2 = boto3.client("ec2")
iam = boto3.client("iam")
sns = boto3.client("sns")
ssm = boto3.client("ssm")

ALERT_TOPIC_ARN = os.environ["ALERT_TOPIC_ARN"]
QUARANTINE_SG_ID = os.environ.get("QUARANTINE_SG_ID", "")


def handler(event, context):
    finding = event.get("detail", {})
    finding_type = finding.get("type", "")
    severity = finding.get("severity", 0)
    account_id = finding.get("accountId", "")
    region = event.get("region", "")

    logger.info(f"Processing finding: {finding_type} | severity={severity} | account={account_id}")

    result = {"finding_type": finding_type, "severity": severity, "actions_taken": []}

    # Route to playbooks
    if "CryptoCurrency" in finding_type or "Bitcoin" in finding_type:
        result["actions_taken"] = isolate_ec2_instance(finding)
    elif "IAMUser/RootCredentialUsage" in finding_type:
        result["actions_taken"] = alert_root_usage(finding, account_id, region)
    elif "UnauthorizedAccess:IAMUser" in finding_type:
        result["actions_taken"] = handle_compromised_iam(finding)
    elif "Backdoor:EC2" in finding_type or "Trojan:EC2" in finding_type:
        result["actions_taken"] = isolate_ec2_instance(finding)
    elif "S3/BucketPubliclyAccessible" in finding_type or "S3/BucketPublicReadGranted" in finding_type:
        result["actions_taken"] = remediate_public_s3(finding)
    elif "Policy:S3/BucketAnonymousAccessGranted" in finding_type:
        result["actions_taken"] = remediate_public_s3(finding)
    else:
        result["actions_taken"] = default_alert(finding, account_id, region)

    # Always create a Security Hub note
    update_finding_workflow(finding.get("id", ""), finding.get("productArn", ""),
                            result["actions_taken"])

    logger.info(f"Incident response complete: {json.dumps(result)}")
    return result


def isolate_ec2_instance(finding: dict) -> list[str]:
    actions = []
    try:
        resources = finding.get("resources", [])
        for resource in resources:
            if resource.get("type") != "AwsEc2Instance":
                continue
            instance_id = resource.get("id", "").split("/")[-1]
            if not instance_id:
                continue

            if QUARANTINE_SG_ID:
                ec2.modify_instance_attribute(
                    InstanceId=instance_id,
                    Groups=[QUARANTINE_SG_ID]
                )
                actions.append(f"Isolated {instance_id} to quarantine security group {QUARANTINE_SG_ID}")

            # Create forensic snapshot
            response = ec2.describe_instances(InstanceIds=[instance_id])
            for reservation in response["Reservations"]:
                for instance in reservation["Instances"]:
                    for mapping in instance.get("BlockDeviceMappings", []):
                        volume_id = mapping["Ebs"]["VolumeId"]
                        ec2.create_snapshot(
                            VolumeId=volume_id,
                            Description=f"Forensic snapshot - GuardDuty finding - {datetime.now(timezone.utc).isoformat()}",
                            TagSpecifications=[{
                                "ResourceType": "snapshot",
                                "Tags": [
                                    {"Key": "Purpose", "Value": "ForensicCapture"},
                                    {"Key": "SourceInstance", "Value": instance_id},
                                ]
                            }]
                        )
                        actions.append(f"Created forensic snapshot of volume {volume_id}")

            _send_alert(f"EC2 INCIDENT: Instance {instance_id} isolated and forensic snapshots created. Finding: {finding.get('type')}")
    except Exception as e:
        logger.error(f"Error isolating EC2 instance: {e}")
        actions.append(f"ERROR: Could not isolate instance - {e}")
    return actions


def handle_compromised_iam(finding: dict) -> list[str]:
    actions = []
    try:
        resources = finding.get("resources", [])
        for resource in resources:
            if resource.get("type") != "AwsIamAccessKey":
                continue
            access_key_id = resource.get("details", {}).get("awsIamAccessKey", {}).get("accessKeyId", "")
            username = resource.get("details", {}).get("awsIamAccessKey", {}).get("userName", "")
            if access_key_id:
                iam.update_access_key(
                    UserName=username,
                    AccessKeyId=access_key_id,
                    Status="Inactive"
                )
                actions.append(f"Disabled access key {access_key_id} for user {username}")
                _send_alert(f"IAM INCIDENT: Access key {access_key_id} for user {username} disabled due to GuardDuty finding: {finding.get('type')}")
    except Exception as e:
        logger.error(f"Error handling compromised IAM: {e}")
        actions.append(f"ERROR: {e}")
    return actions


def alert_root_usage(finding: dict, account_id: str, region: str) -> list[str]:
    message = (
        f"CRITICAL: AWS Root account activity detected!\n"
        f"Account: {account_id}\n"
        f"Region: {region}\n"
        f"Finding: {finding.get('type')}\n"
        f"Description: {finding.get('description')}\n"
        f"Time: {datetime.now(timezone.utc).isoformat()}\n\n"
        f"Immediate investigation required."
    )
    _send_alert(message)
    return [f"Root usage alert sent for account {account_id}"]


def remediate_public_s3(finding: dict) -> list[str]:
    actions = []
    try:
        s3 = boto3.client("s3")
        resources = finding.get("resources", [])
        for resource in resources:
            if resource.get("type") != "AwsS3Bucket":
                continue
            bucket_name = resource.get("id", "").split(":::")[1] if ":::" in resource.get("id", "") else ""
            if not bucket_name:
                continue
            s3.put_public_access_block(
                Bucket=bucket_name,
                PublicAccessBlockConfiguration={
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                }
            )
            actions.append(f"Blocked public access on S3 bucket: {bucket_name}")
            _send_alert(f"S3 REMEDIATED: Public access blocked on bucket {bucket_name}")
    except Exception as e:
        logger.error(f"Error remediating S3: {e}")
        actions.append(f"ERROR: {e}")
    return actions


def default_alert(finding: dict, account_id: str, region: str) -> list[str]:
    message = (
        f"GuardDuty Finding | Severity: {finding.get('severity')}\n"
        f"Type: {finding.get('type')}\n"
        f"Account: {account_id} | Region: {region}\n"
        f"Description: {finding.get('description', '')[:500]}"
    )
    _send_alert(message)
    return [f"Alert sent for finding type: {finding.get('type')}"]


def update_finding_workflow(finding_id: str, product_arn: str, actions: list[str]) -> None:
    if not finding_id or not product_arn:
        return
    try:
        securityhub = boto3.client("securityhub")
        securityhub.batch_update_findings(
            FindingIdentifiers=[{"Id": finding_id, "ProductArn": product_arn}],
            Workflow={"Status": "IN_PROGRESS"},
            Note={
                "Text": f"Auto-remediation triggered. Actions: {'; '.join(actions)}",
                "UpdatedBy": "IncidentResponseLambda"
            }
        )
    except Exception as e:
        logger.warning(f"Could not update Security Hub finding: {e}")


def _send_alert(message: str) -> None:
    try:
        sns.publish(TopicArn=ALERT_TOPIC_ARN, Message=message, Subject="AWS Security Incident")
    except Exception as e:
        logger.error(f"Failed to send SNS alert: {e}")
