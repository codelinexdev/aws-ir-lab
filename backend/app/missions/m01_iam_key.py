"""Mission 01 - Compromised IAM access key.

Narrative: a long-lived access key for `svc-reporting` has leaked. The learne
has to identify the identity from synthetic CloudTrail evidence, inspect the
attached policy, deactivate the key, and replace the policy with a least-privilege
one.

What is real here:
- The IAM user, the access key and the inline policy all exist in the emulator.
- Deactivating the key changes a value that can be read back.
- The policy the analyser inspects is the policy actually stored.

What is simulated:
- The CloudTrail timeline.
- The statement "this identity is now denied".
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

from .. import cloudtrail, store
from ..aws_guard import AwsGuardError, client
from ..policy_analysis import analyse

MISSION_ID = "m01"

USER_NAME = "svc-reporting"
BUCKET = "acme-finance-reports"
LEAKED_KEY_LABEL = "leaked-2026-11"
POLICY_NAME = "reporting-access"

AWS_ERRORS = (ClientError, BotoCoreError, AwsGuardError)

# The deliberately bad starting policy: full S3 plus a bit of IAM read.
OVERSCOPED_POLICY: dict[str, Any] = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ReportingAccess",
            "Effect": "Allow",
            "Action": ["s3:*", "iam:GetUser", "iam:ListUserPolicies"],
            "Resource": "*",
        }
    ],
}

# What a correct remediation looks like. Used only to shape the hints; the
# validator checks properties, not an exact match, so other correct answers pass.
LEAST_PRIVILEGE_EXAMPLE: dict[str, Any] = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "ReadReportingObjects",
            "Effect": "Allow",
            "Action": ["s3:GetObject"],
            "Resource": f"arn:aws:s3:::{BUCKET}/reports/*",
        },
        {
            "Sid": "ListReportingBucket",
            "Effect": "Allow",
            "Action": ["s3:ListBucket"],
            "Resource": f"arn:aws:s3:::{BUCKET}",
        },
    ],
}

STEPS: list[dict[str, Any]] = [
    {
        "id": "investigate",
        "title": "მოძებნე საეჭვო აქტივობა",
        "goal": "CloudTrail-ის ტაიმლაინში იპოვე, რომელმა identity-მ იმუშავა უცნობი IP-დან.",
        "expected": "ნახავ access key-ს, რომელიც ოფისის IP-ის გარდა ორი უცხო IP-დანაც გამოიყენეს.",
        "verify": "ისტორიის გვერდზე მონიშნე საეჭვო მოვლენები.",
    },
    {
        "id": "identify",
        "title": "დაადგინე დაზარალებული identity",
        "goal": "დაადგინე user-ის სახელი და access key id.",
        "expected": f"მიიღებ {USER_NAME}-ს და მის აქტიურ key-ს.",
        "verify": "შეადარე IAM პანელს.",
    },
    {
        "id": "inspect_policy",
        "title": "შეამოწმე უფლებები",
        "goal": "ნახე, რა უფლებები აქვს identity-ს ახლა.",
        "expected": "დაინახავ ზედმეტად ფართო policy-ს (s3:* რესურსზე *).",
        "verify": "policy ანალიზატორი critical finding-ს აჩვენებს.",
    },
    {
        "id": "deactivate_key",
        "title": "გათიშე გაჟონილი key",
        "goal": "გახადე key Inactive.",
        "expected": "key-ის სტატუსი გახდება Inactive.",
        "verify": "ვალიდაცია წაიკითხავს სტატუსს ემულატორიდან.",
    },
    {
        "id": "apply_least_privilege",
        "title": "გამოიყენე least-privilege policy",
        "goal": "შეცვალე inline policy კონკრეტულ მოქმედებებზე და კონკრეტულ bucket-ზე.",
        "expected": "policy აღარ შეიცავს wildcard-ს.",
        "verify": "ანალიზატორი least_privilege=true-ს დააბრუნებს.",
    },
    {
        "id": "verify",
        "title": "დაადასტურე რემედიაცია",
        "goal": "გაუშვი ვალიდაცია და ნახე შედეგი.",
        "expected": "ყველა შემოწმება გავლილია.",
        "verify": "ქულა დაითვლება.",
    },
]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _iam():
    return client("iam")


def _find_key_id(iam, user_name: str) -> str | None:
    try:
        keys = iam.list_access_keys(UserName=user_name).get("AccessKeyMetadata", [])
    except AWS_ERRORS:
        return None
    if not keys:
        return None
    # Prefer an active key; that is the one the learner must disable.
    for key in keys:
        if key.get("Status") == "Active":
            return key["AccessKeyId"]
    return keys[0]["AccessKeyId"]


def seed(force: bool = False) -> dict[str, Any]:
    """Create the mission's starting state.

    Idempotent: running it twice does not create a second user or a second key.
    With `force=True` the mission is torn down first, which is what reset uses.
    """
    if force:
        teardown()

    iam = _iam()
    created: list[str] = []

    try:
        iam.create_user(UserName=USER_NAME)
        created.append(f"user {USER_NAME}")
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "EntityAlreadyExists":
            raise

    key_id = _find_key_id(iam, USER_NAME)
    if key_id is None:
        response = iam.create_access_key(UserName=USER_NAME)
        key_id = response["AccessKey"]["AccessKeyId"]
        created.append(f"access key {key_id}")

    # Always (re)apply the overscoped policy, so the starting state is the same
    # every time even if a previous run left a fixed policy behind.
    iam.put_user_policy(
        UserName=USER_NAME,
        PolicyName=POLICY_NAME,
        PolicyDocument=json.dumps(OVERSCOPED_POLICY),
    )
    created.append(f"policy {POLICY_NAME}")

    # Make sure the key starts Active, otherwise the mission is already solved.
    try:
        iam.update_access_key(UserName=USER_NAME, AccessKeyId=key_id, Status="Active")
    except AWS_ERRORS:
        pass

    timeline = cloudtrail.build_timeline(key_id, USER_NAME, BUCKET)

    # Capture the starting policy so before/after comparison is possible even if
    # the learner overwrites it in place.
    baseline = {
        "captured_at": _now(),
        "policy_document": OVERSCOPED_POLICY,
        "access_key_id": key_id,
        "access_key_status": "Active",
        "analysis": analyse(OVERSCOPED_POLICY, BUCKET),
    }

    store.set_mission(
        MISSION_ID,
        {
            "seeded": True,
            "seeded_at": _now(),
            "user_name": USER_NAME,
            "bucket": BUCKET,
            "policy_name": POLICY_NAME,
            "access_key_id": key_id,
            "baseline": baseline,
            "timeline": timeline,
            "steps": STEPS,
            "started_at": _now(),
            "hints_used": 0,
            "completed": False,
            "history": [],
        },
    )

    return {
        "mission_id": MISSION_ID,
        "created": created,
        "user_name": USER_NAME,
        "access_key_id": key_id,
        "policy_name": POLICY_NAME,
        "message": (
            f"Mission 01 მზადაა. {USER_NAME}-ს აქვს აქტიური key {key_id} "
            f"და ფართო policy {POLICY_NAME}."
        ),
    }


def teardown() -> None:
    """Remove the mission's resources. Missing resources are not an error."""
    iam = _iam()
    try:
        for key in iam.list_access_keys(UserName=USER_NAME).get("AccessKeyMetadata", []):
            iam.delete_access_key(UserName=USER_NAME, AccessKeyId=key["AccessKeyId"])
    except AWS_ERRORS:
        pass
    try:
        for name in iam.list_user_policies(UserName=USER_NAME).get("PolicyNames", []):
            iam.delete_user_policy(UserName=USER_NAME, PolicyName=name)
    except AWS_ERRORS:
        pass
    try:
        iam.delete_user(UserName=USER_NAME)
    except AWS_ERRORS:
        pass
    store.clear_mission(MISSION_ID)


def read_current() -> dict[str, Any]:
    """Read the live IAM state for this mission. Everything here is measured."""
    iam = _iam()
    result: dict[str, Any] = {
        "user_exists": False,
        "access_keys": [],
        "policy_document": None,
        "policy_analysis": None,
        "errors": [],
    }

    try:
        iam.get_user(UserName=USER_NAME)
        result["user_exists"] = True
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "NoSuchEntity":
            return result
        result["errors"].append(str(exc)[:200])
        return result
    except AWS_ERRORS as exc:
        result["errors"].append(str(exc)[:200])
        return result

    try:
        result["access_keys"] = [
            {
                "id": k["AccessKeyId"],
                "status": k["Status"],
                "created": k["CreateDate"].isoformat(),
            }
            for k in iam.list_access_keys(UserName=USER_NAME).get("AccessKeyMetadata", [])
        ]
    except AWS_ERRORS as exc:
        result["errors"].append(str(exc)[:200])

    try:
        policy = iam.get_user_policy(UserName=USER_NAME, PolicyName=POLICY_NAME)
        result["policy_document"] = policy["PolicyDocument"]
        result["policy_analysis"] = analyse(policy["PolicyDocument"], BUCKET)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "NoSuchEntity":
            result["errors"].append(str(exc)[:200])
    except AWS_ERRORS as exc:
        result["errors"].append(str(exc)[:200])

    return result


def validate() -> dict[str, Any]:
    """Check the mission's success criteria against measured state.

    Each check reports `mode` so the UI can label it honestly.
    """
    current = read_current()
    meta = store.get_mission(MISSION_ID)
    expected_key = meta.get("access_key_id")

    checks: list[dict[str, Any]] = []

    # 1. The identity still exists. Deleting it would hide the incident rathe
    #    than remediate it, so this is a check, not a suggestion.
    checks.append(
        {
            "id": "user_preserved",
            "title": "Identity შენარჩუნებულია",
            "passed": current["user_exists"],
            "mode": "REAL",
            "detail": (
                "user არსებობს ემულატორში"
                if current["user_exists"]
                else "user წაშლილია. ინციდენტის დროს identity-ს არ ვშლით, ვზღუდავთ."
            ),
        }
    )

    # 2. The compromised key is disabled. This is the core real check.
    key_status = None
    for key in current["access_keys"]:
        if key["id"] == expected_key:
            key_status = key["status"]
    checks.append(
        {
            "id": "key_deactivated",
            "title": "გაჟონილი key გათიშულია",
            "passed": key_status == "Inactive",
            "mode": "REAL",
            "detail": (
                f"key {expected_key} სტატუსი: {key_status}"
                if key_status
                else "მოსალოდნელი key ვერ მოიძებნა"
            ),
        }
    )

    # 3. No other active key was left behind as a shortcut.
    active_keys = [k["id"] for k in current["access_keys"] if k["status"] == "Active"]
    checks.append(
        {
            "id": "no_other_active_keys",
            "title": "სხვა აქტიური key არ დარჩა",
            "passed": not active_keys,
            "mode": "REAL",
            "detail": (
                "ყველა key Inactive-ია"
                if not active_keys
                else f"ჯერ კიდევ აქტიურია: {', '.join(active_keys)}"
            ),
        }
    )

    # 4. The stored policy is least privilege. The read is real, the enforcement
    #    conclusion is modelled.
    analysis = current["policy_analysis"] or {}
    checks.append(
        {
            "id": "least_privilege",
            "title": "Policy არის least-privilege",
            "passed": bool(analysis.get("least_privilege")),
            "mode": "SIMULATED",
            "detail": (
                "policy აღარ შეიცავს wildcard-ს"
                if analysis.get("least_privilege")
                else "policy კვლავ შეიცავს ზედმეტ უფლებებს"
            ),
        }
    )

    passed = sum(1 for c in checks if c["passed"])
    total = len(checks)
    complete = passed == total

    if meta:
        history = meta.get("history", [])
        history.append({"at": _now(), "passed": passed, "total": total})
        store.patch_mission(
            MISSION_ID,
            completed=complete,
            completed_at=_now() if complete else None,
            history=history[-20:],
        )

    return {
        "mission_id": MISSION_ID,
        "complete": complete,
        "passed": passed,
        "total": total,
        "checks": checks,
        "current": current,
        "mode_note": (
            "სტატუსების წაკითხვა რეალურია. "
            "'წვდომა აიკრძალება' ნაწილი SIMULATED-ია."
        ),
    }


def get_detail() -> dict[str, Any]:
    """Everything the UI needs to render Mission 01."""
    meta = store.get_mission(MISSION_ID)
    if not meta:
        return {
            "mission_id": MISSION_ID,
            "seeded": False,
            "title": "Mission 01 — კომპრომეტირებული IAM access key",
            "message": "მისია ჯერ არ არის გაშვებული. გამოიძახე seed.",
        }

    current = read_current()
    return {
        "mission_id": MISSION_ID,
        "seeded": True,
        "title": "Mission 01 — კომპრომეტირებული IAM access key",
        "user_name": meta.get("user_name"),
        "bucket": meta.get("bucket"),
        "policy_name": meta.get("policy_name"),
        "access_key_id": meta.get("access_key_id"),
        "steps": meta.get("steps", STEPS),
        "timeline": meta.get("timeline", {}),
        "baseline": meta.get("baseline", {}),
        "current": current,
        "completed": meta.get("completed", False),
        "hints_used": meta.get("hints_used", 0),
        "least_privilege_example": LEAST_PRIVILEGE_EXAMPLE,
        "hint": (
            f"სამიზნე bucket არის {BUCKET}. "
            "მოქმედებები: s3:GetObject ობიექტებზე და s3:ListBucket თავად bucket-ზე."
        ),
    }
