"""Static analysis of an IAM policy document.

Important honesty note: the analysis itself is real - it reads the policy that is
actually stored in the emulator and parses the actual JSON. What is simulated is
the conclusion "this identity would be denied", because LocalStack Community does
not enforce IAM. Every finding therefore carries a note saying which part is
measured and which part is modelled.

The analyser is deliberately conservative: it flags patterns that are dangerous
in real AWS rather than trying to be a full IAM evaluator.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# Actions that are effectively full administrative access to the service.
FULL_SERVICE_ACTIONS = {"*"}


@dataclass(frozen=True)
class Finding:
    severity: str  # "critical" | "high" | "medium" | "ok"
    message: str  # Georgian, user facing
    hint: str  # Georgian, what to change

    def as_dict(self) -> dict[str, str]:
        return {"severity": self.severity, "message": self.message, "hint": self.hint}


def _as_list(value: Any) -> list[str]:
    """IAM allows a string or a list in Action/Resource. Normalise to a list."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(v) for v in value]
    return []


def _statements(document: Any) -> list[dict[str, Any]]:
    if not isinstance(document, dict):
        return []
    raw = document.get("Statement", [])
    if isinstance(raw, dict):
        return [raw]
    if isinstance(raw, list):
        return [s for s in raw if isinstance(s, dict)]
    return []


def analyse(document: Any, allowed_bucket: str) -> dict[str, Any]:
    """Return findings plus a verdict for a least-privilege check.

    `allowed_bucket` is the only bucket the identity should be able to touch.
    """
    findings: list[Finding] = []
    statements = _statements(document)

    if not statements:
        findings.append(
            Finding(
                severity="high",
                message="Policy-ში Statement ვერ მოიძებნა.",
                hint="დარწმუნდი, რომ JSON-ს აქვს Statement მასივი.",
            )
        )
        return {
            "least_privilege": False,
            "findings": [f.as_dict() for f in findings],
            "statements": 0,
        }

    allow_statements = [s for s in statements if str(s.get("Effect", "")).lower() == "allow"]
    if not allow_statements:
        findings.append(
            Finding(
                severity="high",
                message="არცერთ Statement-ს არ აქვს Effect: Allow.",
                hint="რემედიაციის შემდეგ identity-ს სამუშაოდ წვდომა მაინც სჭირდება.",
            )
        )

    wildcard_action = False
    wildcard_resource = False
    wrong_bucket = False

    for index, statement in enumerate(allow_statements, start=1):
        actions = _as_list(statement.get("Action"))
        resources = _as_list(statement.get("Resource"))
        sid = statement.get("Sid") or f"Statement {index}"

        for action in actions:
            lowered = action.lower()
            if lowered in FULL_SERVICE_ACTIONS or lowered == "s3:*":
                wildcard_action = True
                findings.append(
                    Finding(
                        severity="critical",
                        message=f'{sid}: Action "{action}" იძლევა სრულ წვდომას S3-ზე.',
                        hint="შეცვალე კონკრეტული მოქმედებებით: s3:GetObject, s3:ListBucket.",
                    )
                )
            elif lowered.endswith(":*"):
                wildcard_action = True
                findings.append(
                    Finding(
                        severity="high",
                        message=f'{sid}: Action "{action}" არის სერვისის მასშტაბის wildcard.',
                        hint="ჩამოწერე საჭირო მოქმედებები ცალ-ცალკე.",
                    )
                )

        if not resources:
            findings.append(
                Finding(
                    severity="high",
                    message=f"{sid}: Resource არ არის მითითებული.",
                    hint="ყოველ Allow Statement-ს უნდა ჰქონდეს Resource.",
                )
            )

        for resource in resources:
            if resource == "*":
                wildcard_resource = True
                findings.append(
                    Finding(
                        severity="critical",
                        message=f'{sid}: Resource "*" ავრცელებს წვდომას ყველა რესურსზე.',
                        hint=f'შემოიფარგლე arn:aws:s3:::{allowed_bucket}-ით.',
                    )
                )
            elif "s3:::" in resource:
                bucket_part = resource.split("s3:::", 1)[1].split("/", 1)[0]
                if bucket_part != allowed_bucket:
                    wrong_bucket = True
                    findings.append(
                        Finding(
                            severity="high",
                            message=f'{sid}: რესურსი ეხება სხვა bucket-ს ("{bucket_part}").',
                            hint=f'დატოვე მხოლოდ "{allowed_bucket}".',
                        )
                    )

    if not wildcard_action and not wildcard_resource and not wrong_bucket and allow_statements:
        findings.append(
            Finding(
                severity="ok",
                message="Policy შემოიფარგლება კონკრეტული მოქმედებებით და კონკრეტული bucket-ით.",
                hint="ეს არის least-privilege-ის მოსალოდნელი ფორმა.",
            )
        )

    least_privilege = (
        bool(allow_statements) and not wildcard_action and not wildcard_resource and not wrong_bucket
    )

    return {
        "least_privilege": least_privilege,
        "findings": [f.as_dict() for f in findings],
        "statements": len(statements),
        # Spelled out because the two halves of this verdict have different status.
        "mode_note": (
            "Policy წაკითხულია რეალურად ემულატორიდან. "
            "მისი აღსრულება LocalStack Community-ში არ ხდება, "
            "ამიტომ დასკვნა 'წვდომა აიკრძალება' არის SIMULATED."
        ),
    }
