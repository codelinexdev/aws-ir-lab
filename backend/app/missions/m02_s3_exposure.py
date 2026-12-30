"""Mission 02 - Exposed S3 bucket.

Narrative: a finance bucket has a bucket policy that lets anyone read it. The
learner has to inspect the policy, correct the JSON by hand, enable Public Access
Block, and verify the result.

What is real here:
- The bucket, its objects, its bucket policy and its Public Access Block all
  exist in the emulator and are read back.
- Writing a corrected policy and enabling PAB both change values that can be read.
- The policy document analysed is the document actually stored.

What is simulated:
- "An unauthorised caller is refused". The emulator returns 200 for unsigned GETs
  with or without a policy and with PAB enabled, so this is a modelled conclusion
  from the stored document, never a real denied request.

Measured on 2026-12-30 (see docs/capabilities.md section 4a): after an explicit
delete-public-access-block the emulator returns NoSuchPublicAccessBlockConfiguration,
so the seeded "PAB is missing" starting state IS observable and the PAB check is
REAL end to end. The all-true default only appears for a bucket that never had
a PAB configured at all. The baseline snapshot is kept as a record of the seed,
not as a substitute for measurement.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

from .. import store
from ..aws_guard import AwsGuardError, client
from ..bucket_policy import analyse

MISSION_ID = "m02"

BUCKET = "acme-finance-reports"
OBJECTS: dict[str, str] = {
    "reports/2026-q3-summary.csv": (
        "quarter,revenue,headcount\n"
        "2026-Q1,4820000,118\n"
        "2026-Q2,5110000,124\n"
        "2026-Q3,4950000,121\n"
    ),
    "customers/accounts-export.json": json.dumps(
        {
            "note": "synthetic data for training only",
            "accounts": [
                {"id": "ACC-1001", "name": "Synthetic Holdings", "tier": "enterprise"},
                {"id": "ACC-1002", "name": "Placeholder Logistics", "tier": "smb"},
            ],
        },
        indent=2,
    ),
    "finance/payroll-2026.csv": "employee_id,department,gross\nEMP-001,engineering,7200\n",
}

AWS_ERRORS = (ClientError, BotoCoreError, AwsGuardError)

# The deliberately unsafe starting policy: anyone may read anything in the bucket.
EXPOSED_POLICY: dict[str, Any] = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "PublicReadForReporting",
            "Effect": "Allow",
            "Principal": "*",
            "Action": ["s3:GetObject"],
            "Resource": f"arn:aws:s3:::{BUCKET}/*",
        }
    ],
}

# A correct remediation: only the reporting identity, only the reports prefix.
SAFE_POLICY_EXAMPLE: dict[str, Any] = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "AllowReportingRoleRead",
            "Effect": "Allow",
            "Principal": {"AWS": "arn:aws:iam::000000000000:user/svc-reporting"},
            "Action": ["s3:GetObject"],
            "Resource": f"arn:aws:s3:::{BUCKET}/reports/*",
        }
    ],
}

STEPS: list[dict[str, Any]] = [
    {
        "id": "inspect_policy",
        "title": "წაიკითხე bucket policy",
        "goal": "ნახე, ვის აქვს წვდომა bucket-ზე.",
        "expected": 'დაინახავ Principal "*"-ს s3:GetObject-ით.',
        "verify": "ანალიზატორი critical finding-ს აჩვენებს.",
    },
    {
        "id": "understand_impact",
        "title": "შეაფასე ზიანი",
        "goal": "გაარკვიე, რომელი ობიექტები არის ხელმისაწვდომი.",
        "expected": "მთელი bucket, მათ შორის customers/ და finance/.",
        "verify": "ობიექტების სია აჩვენებს, რომ reports/-ის გარდა სხვა მონაცემებიც არის.",
    },
    {
        "id": "fix_policy",
        "title": "შეასწორე JSON",
        "goal": 'შეცვალე Principal "*" კონკრეტული identity-ით.',
        "expected": "policy აღარ იძლევა ანონიმურ წვდომას.",
        "verify": "ანალიზატორი anonymous_allowed=false-ს დააბრუნებს.",
    },
    {
        "id": "enable_pab",
        "title": "ჩართე Public Access Block",
        "goal": "ჩართე ოთხივე დაცვის დროშა.",
        "expected": "PAB კონფიგურირებულია და წაკითხვადია.",
        "verify": "ვალიდაცია წაიკითხავს PAB-ს ემულატორიდან.",
    },
    {
        "id": "verify",
        "title": "დაადასტურე",
        "goal": "გაუშვი ვალიდაცია.",
        "expected": "ყველა შემოწმება გავლილია.",
        "verify": "შედეგი REAL და SIMULATED ლეიბლებით.",
    },
]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _s3():
    return client("s3")


def _read_pab() -> dict[str, Any]:
    s3 = _s3()
    try:
        return s3.get_public_access_block(Bucket=BUCKET)["PublicAccessBlockConfiguration"]
    except AWS_ERRORS as exc:
        return {"error": str(exc)[:200]}


def seed(force: bool = False) -> dict[str, Any]:
    """Create the bucket, its objects, the exposed policy, and a baseline snapshot."""
    if force:
        teardown()

    s3 = _s3()
    created: list[str] = []

    try:
        s3.create_bucket(Bucket=BUCKET)
        created.append(f"bucket {BUCKET}")
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code not in ("BucketAlreadyOwnedByYou", "BucketAlreadyExists"):
            raise

    for key, body in OBJECTS.items():
        s3.put_object(Bucket=BUCKET, Key=key, Body=body.encode("utf-8"))
    created.append(f"{len(OBJECTS)} objects")

    # Always re-apply the exposed policy so the starting state is reproducible.
    s3.put_bucket_policy(Bucket=BUCKET, Policy=json.dumps(EXPOSED_POLICY))
    created.append("exposed bucket policy")

    # Remove any PAB a previous run left, so the mission starts from a state the
    # lab records itself. Measured 2026-12-30: after this delete the emulator
    # returns NoSuchPublicAccessBlockConfiguration, so the missing state is
    # observable, not just recorded (capabilities.md section 4a).
    try:
        s3.delete_public_access_block(Bucket=BUCKET)
    except AWS_ERRORS:
        pass

    baseline = {
        "captured_at": _now(),
        "policy_document": EXPOSED_POLICY,
        "policy_analysis": analyse(EXPOSED_POLICY, BUCKET),
        "public_access_block": _read_pab(),
        "pab_note": (
            "Seed-ისას PAB წაიშალა და ემულატორი ამას აბრუნებს "
            "NoSuchPublicAccessBlockConfiguration-ით, ამიტომ 'PAB აკლდა' "
            "საწყისი მდგომარეობა რეალურად გაზომადია. ეს snapshot არის "
            "ჩანაწერი seed-ის შესახებ და არა მტკიცებულების შემცვლელი."
        ),
    }

    store.set_mission(
        MISSION_ID,
        {
            "seeded": True,
            "seeded_at": _now(),
            "bucket": BUCKET,
            "objects": list(OBJECTS),
            "baseline": baseline,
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
        "bucket": BUCKET,
        "object_count": len(OBJECTS),
        "message": (
            f"Mission 02 მზადაა. Bucket-ს {BUCKET} აქვს policy, რომელიც "
            "ნებისმიერ ანონიმურ მომხმარებელს აძლევს წაკითხვის უფლებას."
        ),
    }


def teardown() -> None:
    """Delete the bucket and its contents. Missing resources are not an error."""
    s3 = _s3()
    try:
        listed = s3.list_objects_v2(Bucket=BUCKET).get("Contents", [])
        if listed:
            s3.delete_objects(
                Bucket=BUCKET,
                Delete={"Objects": [{"Key": o["Key"]} for o in listed]},
            )
    except AWS_ERRORS:
        pass
    for attempt in (
        lambda: s3.delete_bucket_policy(Bucket=BUCKET),
        lambda: s3.delete_public_access_block(Bucket=BUCKET),
        lambda: s3.delete_bucket(Bucket=BUCKET),
    ):
        try:
            attempt()
        except AWS_ERRORS:
            pass
    store.clear_mission(MISSION_ID)


def read_current() -> dict[str, Any]:
    """Read the live bucket state. Everything here is measured."""
    s3 = _s3()
    result: dict[str, Any] = {
        "bucket_exists": False,
        "objects": [],
        "policy_document": None,
        "policy_analysis": None,
        "public_access_block": None,
        "errors": [],
    }

    try:
        s3.head_bucket(Bucket=BUCKET)
        result["bucket_exists"] = True
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code in ("404", "NoSuchBucket", "NotFound"):
            return result
        result["errors"].append(str(exc)[:200])
        return result
    except AWS_ERRORS as exc:
        result["errors"].append(str(exc)[:200])
        return result

    try:
        listed = s3.list_objects_v2(Bucket=BUCKET)
        result["objects"] = [o["Key"] for o in listed.get("Contents", [])]
    except AWS_ERRORS as exc:
        result["errors"].append(str(exc)[:200])

    try:
        policy = s3.get_bucket_policy(Bucket=BUCKET).get("Policy")
        result["policy_document"] = json.loads(policy) if policy else None
        if result["policy_document"] is not None:
            result["policy_analysis"] = analyse(result["policy_document"], BUCKET)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code != "NoSuchBucketPolicy":
            result["errors"].append(str(exc)[:200])
    except AWS_ERRORS as exc:
        result["errors"].append(str(exc)[:200])

    result["public_access_block"] = _read_pab()

    return result


def validate() -> dict[str, Any]:
    """Check Mission 02's success criteria against measured state."""
    current = read_current()
    meta = store.get_mission(MISSION_ID)
    checks: list[dict[str, Any]] = []

    # 1. The bucket still exists.
    checks.append(
        {
            "id": "bucket_preserved",
            "title": "Bucket შენარჩუნებულია",
            "passed": current["bucket_exists"],
            "mode": "REAL",
            "detail": (
                "bucket არსებობს"
                if current["bucket_exists"]
                else "bucket წაშლილია. ინციდენტის დროს მონაცემებს არ ვშლით."
            ),
        }
    )

    # 2. The stored policy no longer grants anonymous access. The read is real;
    #    the enforcement conclusion is modelled.
    analysis = current["policy_analysis"] or {}
    policy_ok = current["policy_document"] is not None and not analysis.get(
        "anonymous_allowed", True
    )
    checks.append(
        {
            "id": "policy_not_public",
            "title": "Policy აღარ იძლევს ანონიმურ წვდომას",
            "passed": policy_ok,
            "mode": "SIMULATED",
            "detail": (
                "policy-ში wildcard principal აღარ არის"
                if policy_ok
                else "policy კვლავ რთავს ანონიმურ წვდომას ან საერთოდ არ არსებობს"
            ),
        }
    )

    # 3. The policy still grants the intended identity access. Removing the policy
    #    entirely would "fix" exposure by breaking the workload, which is not a
    #    remediation, so this is checked separately.
    principal_ok = False
    if current["policy_document"] is not None:
        for statement in current["policy_document"].get("Statement", []):
            if str(statement.get("Effect", "")).lower() != "allow":
                continue
            principal = statement.get("Principal")
            if isinstance(principal, dict):
                values = principal.get("AWS")
                values = values if isinstance(values, list) else [values]
                if any(isinstance(v, str) and "svc-reporting" in v for v in values):
                    principal_ok = True
    checks.append(
        {
            "id": "intended_principal_present",
            "title": "სამიზნე identity შენარჩუნებულია",
            "passed": principal_ok,
            "mode": "REAL",
            "detail": (
                "policy მიუთითებს svc-reporting-ზე"
                if principal_ok
                else "policy აღარ აძლევს svc-reporting-ს წვდომას. მთლიანად წაშლა რემედიაცია არ არის."
            ),
        }
    )

    # 4. Public Access Block is configured with all four flags. Fully REAL: the
    #    seeded state (deleted PAB -> NoSuchPublicAccessBlockConfiguration) and
    #    the remediated state (four readable flags) are both measured.
    pab = current["public_access_block"] or {}
    required = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
    pab_ok = all(pab.get(flag) is True for flag in required)
    checks.append(
        {
            "id": "public_access_block",
            "title": "Public Access Block ჩართულია",
            "passed": pab_ok,
            "mode": "REAL",
            "detail": "ოთხივე დროშა true-ია" if pab_ok else "PAB არ არის სრულად ჩართული",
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
            "Bucket policy და PAB წაკითხულია რეალურად. "
            "'ანონიმური წვდომა აიკრძალება' არის SIMULATED."
        ),
    }


def get_detail() -> dict[str, Any]:
    """Everything the UI needs to render Mission 02."""
    meta = store.get_mission(MISSION_ID)
    if not meta:
        return {
            "mission_id": MISSION_ID,
            "seeded": False,
            "title": "Mission 02 — გამოქვეყნებული S3 bucket",
            "message": "მისია ჯერ არ არის გაშვებული. გამოიძახე seed.",
        }

    return {
        "mission_id": MISSION_ID,
        "seeded": True,
        "title": "Mission 02 — გამოქვეყნებული S3 bucket",
        "bucket": meta.get("bucket"),
        "objects": meta.get("objects", []),
        "steps": meta.get("steps", STEPS),
        "baseline": meta.get("baseline", {}),
        "current": read_current(),
        "completed": meta.get("completed", False),
        "hints_used": meta.get("hints_used", 0),
        "safe_policy_example": SAFE_POLICY_EXAMPLE,
        "hint": (
            "Principal უნდა იყოს კონკრეტული ARN და არა \"*\". "
            f"რესურსი შემოიფარგლე arn:aws:s3:::{BUCKET}/reports/*-ით. "
            "შემდეგ ჩართე PAB ოთხივე დროშით."
        ),
    }
