"""Synthetic CloudTrail events for Mission 01.

Why synthetic: CloudTrail is not available in LocalStack Community (verified in
docs/capabilities.md section 4b). These events are authored, not collected.

The generator is still careful about consistency: the access key id, the source
addresses and the event ordering are taken from the seeded lab state, so the
timeline the learner investigates matches the IAM identity that actually exists
in the emulator. Only the events themselves are invented.

Event shape follows the real CloudTrail JSON structure closely enough that the
learner practises reading genuine field names (eventTime, eventSource,
userIdentity.accessKeyId, sourceIPAddress, ...).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

# Addresses used for the "attacker" in the narrative. Documentation ranges only,
# so nothing here can collide with a real network.
ATTACKER_IPS = ["203.0.113.47", "198.51.100.23"]
OFFICE_IP = "192.0.2.10"


def _event(
    when: datetime,
    event_name: str,
    *,
    access_key_id: str,
    user_name: str,
    source_ip: str,
    user_agent: str,
    error: str | None = None,
    request_parameters: dict[str, Any] | None = None,
    resources: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    event: dict[str, Any] = {
        "eventVersion": "1.09",
        "eventTime": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "eventSource": "s3.amazonaws.com" if event_name.startswith("s3") else "iam.amazonaws.com",
        "eventName": event_name,
        "awsRegion": "us-east-1",
        "sourceIPAddress": source_ip,
        "userAgent": user_agent,
        "userIdentity": {
            "type": "IAMUser",
            "principalId": f"AIDA{access_key_id[-17:]}",
            "arn": f"arn:aws:iam::000000000000:user/{user_name}",
            "accountId": "000000000000",
            "accessKeyId": access_key_id,
            "userName": user_name,
        },
        "requestParameters": request_parameters or {},
        "responseElements": None,
        "eventType": "AwsApiCall",
        "managementEvent": not event_name.startswith("s3"),
        "readOnly": event_name in {"GetObject", "ListBucket", "GetBucketPolicy", "ListBuckets"},
    }
    if resources:
        event["resources"] = resources
    if error:
        event["errorCode"] = error
        event["errorMessage"] = "Access denied" if error == "AccessDenied" else error
    return event


def build_timeline(access_key_id: str, user_name: str, bucket: str) -> dict[str, Any]:
    """Return a timeline of events for the investigation.

    The narrative: normal office usage, then the key is used from two unfamilia
    addresses, enumerating buckets and pulling objects it should not touch.
    """
    base = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=6)
    events: list[dict[str, Any]] = []

    # 1. Baseline: the identity doing its normal job from the office.
    events.append(
        _event(
            base,
            "ListBucket",
            access_key_id=access_key_id,
            user_name=user_name,
            source_ip=OFFICE_IP,
            user_agent="aws-cli/2.40.3 Python/3.12.3 Linux",
            request_parameters={"bucketName": bucket, "prefix": "reports/"},
            resources=[{"type": "AWS::S3::Bucket", "ARN": f"arn:aws:s3:::{bucket}"}],
        )
    )
    events.append(
        _event(
            base + timedelta(minutes=4),
            "GetObject",
            access_key_id=access_key_id,
            user_name=user_name,
            source_ip=OFFICE_IP,
            user_agent="aws-cli/2.40.3 Python/3.12.3 Linux",
            request_parameters={"bucketName": bucket, "key": "reports/2026-q3-summary.csv"},
            resources=[{"type": "AWS::S3::Object", "ARN": f"arn:aws:s3:::{bucket}/reports/2026-q3-summary.csv"}],
        )
    )

    # 2. Three hours later the same key appears from an unfamiliar address.
    attacker_time = base + timedelta(hours=3, minutes=11)
    events.append(
        _event(
            attacker_time,
            "ListBuckets",
            access_key_id=access_key_id,
            user_name=user_name,
            source_ip=ATTACKER_IPS[0],
            user_agent="Boto3/1.35.90 Python/3.11.9 Linux/6.1.0",
            error="AccessDenied",
        )
    )
    events.append(
        _event(
            attacker_time + timedelta(minutes=2),
            "ListBucket",
            access_key_id=access_key_id,
            user_name=user_name,
            source_ip=ATTACKER_IPS[0],
            user_agent="Boto3/1.35.90 Python/3.11.9 Linux/6.1.0",
            request_parameters={"bucketName": bucket},
            resources=[{"type": "AWS::S3::Bucket", "ARN": f"arn:aws:s3:::{bucket}"}],
        )
    )

    # 3. Bulk object reads, which is what the overly-permissive policy allows.
    for index, key in enumerate(
        [
            "reports/2026-q1-summary.csv",
            "reports/2026-q2-summary.csv",
            "reports/2026-q3-summary.csv",
            "customers/accounts-export.json",
            "finance/payroll-2026.xlsx",
        ]
    ):
        events.append(
            _event(
                attacker_time + timedelta(minutes=3 + index),
                "GetObject",
                access_key_id=access_key_id,
                user_name=user_name,
                source_ip=ATTACKER_IPS[0],
                user_agent="Boto3/1.35.90 Python/3.11.9 Linux/6.1.0",
                request_parameters={"bucketName": bucket, "key": key},
                resources=[{"type": "AWS::S3::Object", "ARN": f"arn:aws:s3:::{bucket}/{key}"}],
            )
        )

    # 4. The key is also used to look at IAM, which is a clear escalation signal.
    events.append(
        _event(
            attacker_time + timedelta(minutes=12),
            "GetUser",
            access_key_id=access_key_id,
            user_name=user_name,
            source_ip=ATTACKER_IPS[1],
            user_agent="Boto3/1.35.90 Python/3.11.9 Linux/6.1.0",
            request_parameters={"userName": user_name},
        )
    )
    events.append(
        _event(
            attacker_time + timedelta(minutes=13),
            "ListUserPolicies",
            access_key_id=access_key_id,
            user_name=user_name,
            source_ip=ATTACKER_IPS[1],
            user_agent="Boto3/1.35.90 Python/3.11.9 Linux/6.1.0",
            request_parameters={"userName": user_name},
        )
    )

    return {
        "mode": "SIMULATED",
        "mode_note": (
            "CloudTrail არ არის ხელმისაწვდომი LocalStack Community-ში. "
            "მოვლენები ავტორისეულია, მაგრამ access key, user და bucket "
            "შეესაბამება ლაბში რეალურად არსებულ რესურსებს."
        ),
        "attacker_ips": ATTACKER_IPS,
        "office_ip": OFFICE_IP,
        "events": events,
    }
