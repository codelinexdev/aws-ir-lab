"""Analysis of an S3 bucket policy document.

Honesty split, same rule as the IAM analyser: the document analysed here is the
one actually stored in the emulator, so every statement about the document is
REAL. The conclusion "anonymous access would be refused" is modelled, because
LocalStack Community returns 200 for unsigned GETs regardless of policy
(verified in docs/capabilities.md section 4).

The analyser is deliberately conservative. It flags patterns that are dangerous
in real AWS; it does not try to be a full IAM policy evaluator.
"""

from __future__ import annotations

from typing import Any

# Condition keys that genuinely narrow who can use a wildcard principal.
# A statement with one of these is not "open to the internet" in the AWS sense.
RESTRICTIVE_CONDITION_KEYS = {
    "aws:sourcevpc",
    "aws:sourcevpce",
    "aws:sourceip",
    "aws:principalorgid",
    "aws:sourceaccount",
    "aws:principalarn",
}

# Actions that let the caller change data or the bucket itself.
WRITE_MARKERS = ("putobject", "deleteobject", "putbucketpolicy", "putbucketacl", "deletebucket")


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _statements(document: Any) -> list[dict[str, Any]]:
    if not isinstance(document, dict):
        return []
    raw = document.get("Statement", [])
    if isinstance(raw, dict):
        return [raw]
    if isinstance(raw, list):
        return [s for s in raw if isinstance(s, dict)]
    return []


def _principal_is_wildcard(principal: Any) -> bool:
    """True for `"*"` and for `{"AWS": "*"}` or `{"AWS": ["*"]}`."""
    if principal == "*":
        return True
    if isinstance(principal, dict):
        for value in _as_list(principal.get("AWS")):
            if value == "*":
                return True
    return False


def _condition_is_restrictive(statement: dict[str, Any]) -> bool:
    condition = statement.get("Condition")
    if not isinstance(condition, dict):
        return False
    for operator_block in condition.values():
        if not isinstance(operator_block, dict):
            continue
        for key in operator_block:
            if str(key).lower() in RESTRICTIVE_CONDITION_KEYS:
                return True
    return False


def analyse(document: Any, bucket: str) -> dict[str, Any]:
    """Return public-access findings plus a verdict for the stored document."""
    findings: list[dict[str, str]] = []
    statements = _statements(document)
    allow_statements = [s for s in statements if str(s.get("Effect", "")).lower() == "allow"]

    public_read = False
    public_write = False
    open_statements: list[str] = []

    for index, statement in enumerate(allow_statements, start=1):
        sid = statement.get("Sid") or f"Statement {index}"

        if not _principal_is_wildcard(statement.get("Principal")):
            continue

        if _condition_is_restrictive(statement):
            findings.append(
                {
                    "severity": "medium",
                    "message": (
                        f'{sid}: Principal "*" არის, მაგრამ Condition ზღუდავს '
                        "წვდომას (VPC/IP/Organization)."
                    ),
                    "hint": "პირდაპირი ინტერნეტიდან წვდომა დაბლოკილია, მაგრამ დაადასტურე პირობა.",
                }
            )
            continue

        open_statements.append(sid)
        actions = [str(a).lower() for a in _as_list(statement.get("Action"))]

        if any(a in ("*", "s3:*") for a in actions):
            public_read = True
            public_write = True
            findings.append(
                {
                    "severity": "critical",
                    "message": f'{sid}: Principal "*" სრული s3:* წვდომით — bucket-ის სრული კონტროლი.',
                    "hint": "წაშალე wildcard principal და მიუთითე კონკრეტული identity.",
                }
            )
        else:
            if any(a.endswith("getobject") or a in ("s3:listbucket", "listbucket") for a in actions):
                public_read = True
                findings.append(
                    {
                        "severity": "critical",
                        "message": f'{sid}: ნებისმიერ ანონიმურ მომხმარებელს შეუძლია ობიექტების წაკითხვა.',
                        "hint": 'შეცვალე Principal "*" კონკრეტული user-ის ARN-ით.',
                    }
                )
            if any(marker in a for a in actions for marker in WRITE_MARKERS):
                public_write = True
                findings.append(
                    {
                        "severity": "critical",
                        "message": f"{sid}: ანონიმურ მომხმარებელს შეუძლია მონაცემების შეცვლა ან წაშლა.",
                        "hint": "წაშალე ჩაწერის მოქმედებები wildcard principal-ისგან.",
                    }
                )

        for resource in (str(r) for r in _as_list(statement.get("Resource"))):
            if resource == "*":
                findings.append(
                    {
                        "severity": "high",
                        "message": f'{sid}: Resource "*" — bucket policy-ში ეს ჩვეულებრივ შეცდომაა.',
                        "hint": f'მიუთითე arn:aws:s3:::{bucket} ან arn:aws:s3:::{bucket}/*.',
                    }
                )
            elif "s3:::" in resource:
                target = resource.split("s3:::", 1)[1].split("/", 1)[0]
                if target != bucket:
                    findings.append(
                        {
                            "severity": "high",
                            "message": f'{sid}: რესურსი ეხება სხვა bucket-ს ("{target}").',
                            "hint": f'დატოვე მხოლოდ "{bucket}".',
                        }
                    )

    if not statements:
        findings.append(
            {
                "severity": "high",
                "message": "Policy-ში Statement ვერ მოიძებნა.",
                "hint": "დარწმუნდი, რომ JSON-ს აქვს Statement მასივი.",
            }
        )
    elif not findings:
        findings.append(
            {
                "severity": "ok",
                "message": "Policy არ იძლევა ანონიმურ წვდომას.",
                "hint": "ეს არის მოსალოდნელი მდგომარეობა.",
            }
        )

    return {
        "anonymous_allowed": bool(open_statements),
        "public_read": public_read,
        "public_write": public_write,
        "open_statements": open_statements,
        "statements": len(statements),
        "findings": findings,
        "mode_note": (
            "Policy წაკითხულია რეალურად ემულატორიდან, ამიტომ დოკუმენტის შესახებ ყველა "
            "დასკვნა REAL-ია. 'ანონიმური წვდომა აიკრძალება' კი SIMULATED-ია, რადგან "
            "LocalStack Community bucket policy-ს ანონიმური მოთხოვნისთვის არ აღასრულებს."
        ),
    }
