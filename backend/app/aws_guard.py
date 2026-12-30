"""Single choke point for every AWS call the backend makes.

The guard exists to make an accident impossible, not merely unlikely:

1. Only an allow-listed emulator endpoint is accepted.
2. Only fake credential values are accepted.
3. The environment is scrubbed of any inherited profile files.

If any check fails we raise instead of proceeding, so a misconfiguration
surfaces as a loud error rather than a call to real AWS.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from urllib.parse import urlparse

import boto3
from botocore.config import Config

# Hosts that are unambiguously the local emulator.
ALLOWED_HOSTS = {"localstack", "localhost", "127.0.0.1", "::1"}

# The only credential values this lab ever uses.
ALLOWED_KEYS = {"test", "dummy", "lab", "fake", "synthetic"}

# Values that must never appear, because they look like real AWS credentials.
REAL_KEY_PREFIXES = ("AKIA", "ASIA", "AIDA", "AROA")


class AwsGuardError(RuntimeError):
    """Raised when a call would leave the local lab."""


@dataclass(frozen=True)
class Endpoint:
    url: str
    host: str
    port: int | None


def validate_endpoint(raw_url: str | None) -> Endpoint:
    """Reject anything that is not the local emulator."""
    if not raw_url:
        raise AwsGuardError("AWS_ENDPOINT_URL is not set; refusing to call AWS")

    parsed = urlparse(raw_url)
    if parsed.scheme not in ("http", "https"):
        raise AwsGuardError(f"unsupported scheme in endpoint: {parsed.scheme!r}")

    host = (parsed.hostname or "").lower()
    if not host:
        raise AwsGuardError(f"endpoint has no host: {raw_url!r}")
    if host not in ALLOWED_HOSTS:
        raise AwsGuardError(
            f"endpoint host {host!r} is not the local emulator. "
            f"Allowed hosts: {sorted(ALLOWED_HOSTS)}"
        )

    return Endpoint(url=raw_url.rstrip("/"), host=host, port=parsed.port)


def validate_credentials(key_id: str | None, secret: str | None) -> None:
    """Reject anything that looks like a real AWS credential."""
    if not key_id or not secret:
        raise AwsGuardError("fake credentials are required; refusing to use ambient credentials")

    lowered = key_id.lower()
    if not any(allowed in lowered for allowed in ALLOWED_KEYS):
        raise AwsGuardError(
            f"access key id {key_id[:4]}... is not a known fake value. "
            "This lab only runs with placeholder credentials."
        )

    if key_id.upper().startswith(REAL_KEY_PREFIXES):
        raise AwsGuardError(
            f"access key id starts with {key_id[:4]}, which is a real AWS key prefix. "
            "Refusing to proceed."
        )


def scrub_environment() -> None:
    """Make sure no profile or credential file can be discovered."""
    os.environ["AWS_CONFIG_FILE"] = "/dev/null"
    os.environ["AWS_SHARED_CREDENTIALS_FILE"] = "/dev/null"
    os.environ["AWS_EC2_METADATA_DISABLED"] = "true"
    os.environ.pop("AWS_PROFILE", None)
    os.environ.pop("AWS_SESSION_TOKEN", None)


def client(service: str):
    """Build a boto3 client that can only talk to the local emulator."""
    endpoint = validate_endpoint(os.environ.get("AWS_ENDPOINT_URL"))
    key_id = os.environ.get("AWS_ACCESS_KEY_ID")
    secret = os.environ.get("AWS_SECRET_ACCESS_KEY")
    validate_credentials(key_id, secret)
    scrub_environment()

    return boto3.client(
        service,
        endpoint_url=endpoint.url,
        region_name=os.environ.get("AWS_DEFAULT_REGION", "us-east-1"),
        aws_access_key_id=key_id,
        aws_secret_access_key=secret,
        config=Config(
            retries={"max_attempts": 2, "mode": "standard"},
            connect_timeout=3,
            read_timeout=10,
            # LocalStack does not always match the newest signing behaviour.
            signature_version="s3v4",
        ),
    )


def describe_target() -> dict:
    """Non-secret summary of where the backend is pointed, for /health."""
    try:
        endpoint = validate_endpoint(os.environ.get("AWS_ENDPOINT_URL"))
    except AwsGuardError as exc:
        return {"ok": False, "error": str(exc)}
    return {
        "ok": True,
        "endpoint": endpoint.url,
        "host": endpoint.host,
        "region": os.environ.get("AWS_DEFAULT_REGION", "us-east-1"),
    }
