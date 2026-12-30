"""Read real lab state from the emulator.

Everything returned here is measured, not remembered. The dashboard draws its
diagram from this payload, so the diagram cannot claim something the lab has not
actually got.

Design note: every probe goes through `_probe`, which returns a `(value, error)`
pair. Errors become data in the payload instead of raising, so one missing
permission or one absent bucket policy can never blank the whole dashboard.
"""

from __future__ import annotations

import os
import subprocess
from typing import Any, Callable

from botocore.exceptions import BotoCoreError, ClientError

from .aws_guard import AwsGuardError, client

PROBE_ERRORS = (ClientError, BotoCoreError, AwsGuardError)


def _probe(fn: Callable[[], Any], default: Any) -> tuple[Any, str | None]:
    """Run a probe. On failure return the default plus a short error string."""
    try:
        return fn(), None
    except PROBE_ERRORS as exc:
        return default, str(exc)[:300]


def read_iam() -> dict:
    iam = client("iam")

    raw_users, error = _probe(
        lambda: [
            {
                "name": u["UserName"],
                "arn": u["Arn"],
                "created": u["CreateDate"].isoformat(),
            }
            for u in iam.list_users().get("Users", [])
        ],
        [],
    )
    if error:
        return {"users": [], "error": error}

    users = []
    for user in raw_users:
        name = user["name"]

        keys, key_error = _probe(
            lambda n=name: [
                {
                    "id": k["AccessKeyId"],
                    "status": k["Status"],
                    "created": k["CreateDate"].isoformat(),
                }
                for k in iam.list_access_keys(UserName=n).get("AccessKeyMetadata", [])
            ],
            [],
        )
        policies, policy_error = _probe(
            lambda n=name: list(iam.list_user_policies(UserName=n).get("PolicyNames", [])),
            [],
        )

        users.append(
            {
                **user,
                "access_keys": keys,
                "inline_policies": policies,
                "probe_errors": [e for e in (key_error, policy_error) if e],
            }
        )

    return {"users": users}


def read_s3() -> dict:
    s3 = client("s3")

    names, error = _probe(
        lambda: [b["Name"] for b in s3.list_buckets().get("Buckets", [])],
        [],
    )
    if error:
        return {"buckets": [], "error": error}

    buckets = []
    for name in names:
        # A bucket with no policy raises NoSuchBucketPolicy. That is a normal
        # state, not an error, so it is reported as `has_bucket_policy: False`.
        pab, pab_error = _probe(
            lambda n=name: s3.get_public_access_block(Bucket=n)[
                "PublicAccessBlockConfiguration"
            ],
            None,
        )
        policy, _ = _probe(lambda n=name: s3.get_bucket_policy(Bucket=n).get("Policy"), None)

        buckets.append(
            {
                "name": name,
                "public_access_block": pab if pab is not None else {"missing": True},
                "has_bucket_policy": bool(policy),
                "probe_errors": [e for e in (pab_error,) if e and "NoSuchPublicAccessBlock" not in e],
            }
        )

    return {"buckets": buckets}


def read_containers() -> dict:
    """Ask Docker which lab containers are actually running.

    Read-only: the socket is mounted read-only in compose, so this cannot start
    or stop anything even by accident.
    """
    try:
        out = subprocess.run(
            ["docker", "ps", "--filter", "name=ir-", "--format", "{{.Names}}\t{{.Status}}"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"available": False, "error": str(exc)[:200], "containers": []}

    if out.returncode != 0:
        return {"available": False, "error": out.stderr.strip()[:200], "containers": []}

    containers = []
    for line in out.stdout.splitlines():
        if "\t" in line:
            name, status = line.split("\t", 1)
            containers.append({"name": name, "status": status})
    return {"available": True, "containers": containers}


def read_state() -> dict:
    """The one payload the dashboard trusts."""
    return {
        "lab_network": os.environ.get("LAB_NETWORK", "lab"),
        "emulator": {
            "image": os.environ.get("LOCALSTACK_IMAGE", "localstack/localstack:4.9.2"),
            "edition": "community",
        },
        "iam": read_iam(),
        "s3": read_s3(),
        "containers": read_containers(),
        "missions": read_missions(),
        "evidence": [],
    }


def read_missions() -> list[dict]:
    """Mission summary for the dashboard. Seeded/completed come from the store."""
    from .missions import MISSIONS

    summary = []
    for mission_id, module in MISSIONS.items():
        try:
            detail = module.get_detail()
        except Exception as exc:  # noqa: BLE001 - one bad mission must not blank the page
            summary.append(
                {"id": mission_id, "title": mission_id, "seeded": False,
                 "completed": False, "error": str(exc)[:200]}
            )
            continue
        summary.append(
            {
                "id": mission_id,
                "title": detail.get("title"),
                "seeded": detail.get("seeded", False),
                "completed": detail.get("completed", False),
            }
        )
    return summary
