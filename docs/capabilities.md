# Lab Capabilities (verified 2026-12-25)

This file is the single source of truth for what the lab can really do.
Every entry below was produced by running a script in `scripts/`, not by reading docs.

Environment: WSL2 Ubuntu 24.04.1, Docker 29.10.1, Docker Compose v5.8.1,
AWS CLI 2.40.3, Python 3.12.3, Node 20.20.2, 12 CPU, 16 GB RAM.

## 1. LocalStack image and edition

| Item | Value | Evidence |
| --- | --- | --- |
| Image tag | `localstack/localstack:4.9.2` | `scripts/find-community-tag.sh` |
| Edition reported by API | `community` | `/_localstack/health` -> `"edition": "community"` |
| Auth token required | **No** for 4.9.2 | container started with no `LOCALSTACK_AUTH_TOKEN` |
| Auth token required | **Yes** for `2026.12.2` | exit code 55, `License activation failed` |

The current `latest` / `2026.12.2` images refuse to boot without a license token.
`4.9.2` is the newest tag that was verified to start without one. The tag is pinned.

Health endpoint on 4.9.2 reports `iam`, `s3`, `sts` as `available`, `cloudtrail` as
`disabled`. All other services are `disabled` because they are not enabled in
`SERVICES`.

## 2. IAM

Script: `scripts/iam-debug.sh`. All calls used endpoint `http://127.0.0.1:4599`.

| Operation | Result | Notes |
| --- | --- | --- |
| `iam create-user` | REAL | returns `arn:aws:iam::000000000000:user/svc-reporting` |
| `iam get-user` | REAL | |
| `iam list-users` | REAL | |
| `iam put-user-policy` | REAL | inline JSON policy is stored and returned verbatim |
| `iam get-user-policy` | REAL | |
| `iam create-access-key` | REAL | key ids are prefixed `LKIAQ...`, not `AKIA...` |
| `iam update-access-key --status Inactive` | REAL | |
| `iam list-access-keys` | REAL | `Status` column reflects the change |
| duplicate `create-user` | REAL | returns `EntityAlreadyExists`, matching AWS |

Consequences for the lab:
- Key deactivation is genuinely observable through a second API read.
- Access key ids from the emulator start with `LKIAQ`, which is itself a useful
  teaching point: it distinguishes emulator keys from real `AKIA` keys.
- The `aws_guard` check must therefore not rely on the `AKIA` prefix alone.

## 3. IAM policy enforcement

Script: `scripts/capability-probe.sh`, section "IAM enforcement".

The container was started with `ENFORCE_IAM=1` and `IAM_SOFT_MODE=0`.
A user with **no policies attached** was still allowed to call `s3api list-buckets`.

| Claim | Verdict |
| --- | --- |
| IAM policies are enforced by LocalStack Community | **SIMULATED only** |

So in this lab, "this identity is denied" is never demonstrated by an actual denied
API call. The Validation Engine instead reads the stored policy document and applies
a static least-privilege analysis. Any UI result that depends on this is labelled
`SIMULATED`.

## 4. S3

Scripts: `scripts/capability-probe.sh`, `scripts/s3-anon-debug.sh`.

| Operation | Result |
| --- | --- |
| `s3api create-bucket` | REAL |
| `s3api put-object` / `get-object` | REAL |
| `s3api put-bucket-policy` | REAL, policy stored verbatim |
| `s3api get-bucket-policy` | REAL |
| `s3api put-public-access-block` | REAL |
| `s3api get-public-access-block` | REAL, values persist |

### Anonymous access is NOT enforced

Measured HTTP status for an unsigned `GET /acme-finance-reports/reports/q4.json`:

| Configuration | Status | AWS would return |
| --- | --- | --- |
| No bucket policy at all | `200` | `403` |
| `Principal: "*"` public-read policy | `200` | `200` |
| Public policy + Public Access Block fully enabled | `200` | `403` |

Both the default-deny and the Public Access Block are ignored for anonymous
requests. `put-bucket-policy` also does not reject a public policy when
`BlockPublicPolicy=true`.

Consequences for Mission 02:
- Reading and diffing the stored bucket policy and PAB config is `REAL`.
- "An unauthorized user cannot download the object" is `SIMULATED`, derived from
  static analysis of the policy plus the PAB flags.
- The UI must show the expected AWS status next to the measured emulator status.

## 4a. Public Access Block "unset" state

Measured on `localstack/localstack:4.9.2`:

```text
$ aws --endpoint-url http://127.0.0.1:4566 s3api create-bucket --bucket pab-probe2
$ aws --endpoint-url http://127.0.0.1:4566 s3api get-public-access-block --bucket pab-probe2
{
    "PublicAccessBlockConfiguration": {
        "BlockPublicAcls": true,
        "IgnorePublicAcls": true,
        "BlockPublicPolicy": true,
        "RestrictPublicBuckets": true
    }
}
```

The emulator returns a fully-enabled PAB for a bucket that **never had one
configured**. Real S3 raises `NoSuchPublicAccessBlockConfiguration` in that case.

**Update, measured 2026-12-30**: after an explicit `delete-public-access-block`
the emulator *does* raise the error:

```text
$ aws --endpoint-url http://127.0.0.1:4566 s3api get-public-access-block --bucket acme-finance-reports
An error occurred (NoSuchPublicAccessBlockConfiguration) when calling the GetPublicAccessBlock operation:
The public access block configuration was not found
```

| Question | Answer |
| --- | --- |
| Can the lab distinguish "PAB never set" from "PAB enabled"? | **No** (all-true default) |
| Can the lab distinguish "PAB explicitly deleted" from "PAB enabled"? | **Yes**, `REAL` (`NoSuchPublicAccessBlockConfiguration`) |
| Can it verify the four flag values after `put-public-access-block`? | Yes, `REAL` |

Consequences for Mission 02:
- The seed explicitly deletes the PAB, so the "PAB is missing" starting state
  is **measured, not assumed**: the live read returns the error above.
- The baseline snapshot at seed time is kept as a record of what was seeded,
  not as a substitute for measurement.
- Verifying the final flag values stays `REAL`.

## 4b. CloudTrail is unavailable

```text
$ aws --endpoint-url http://127.0.0.1:4566 cloudtrail describe-trails
An error occurred (InternalFailure) ... The API for service 'cloudtrail' is not enabled
```

Mission 01's investigation timeline is therefore synthetic JSON unde
`scenarios/`. It is authored to be internally consistent with the IAM state the
seed creates, and the UI marks the timeline panel `SIMULATED`.

## 5. SSH and Linux containers

Script: `scripts/ssh-feasibility.sh`.

| Capability | Result |
| --- | --- |
| `sshd` in an Alpine container | REAL |
| Failed password logins produce `Failed password for ... from <ip>` | REAL |
| Successful login produces `Accepted password for ... from <ip>` | REAL |
| Log lines are appendable to `/var/log/auth.log` | REAL |
| `iptables` inside a container with `--cap-add NET_ADMIN` | REAL (`IPTABLES_OK`) |
| `sha256sum` for evidence hashing inside the container | REAL |

A probe run produced 21 log lines containing five failed attempts and one
`Accepted password` from the attacker address `172.21.0.3`. Mission 03 is therefore
fully real on the Linux side: the logs are genuine sshd output, and both the
network block and the config change are enforceable and testable.

## 6. Network architecture (validated)

Script: `scripts/architecture-validation.sh`.

Key finding: a container attached **only** to an `--internal` network cannot
publish ports to the host. Docker installs no gateway for such a network, so
`-p 127.0.0.1:PORT:PORT` silently produces an unreachable port (`curl` returns `000`)
even though the service answers inside the container.

Working layout, verified:

```
host (127.0.0.1)
  |  published port
ir-edge   (bridge)      : proxy container only
  |                      proxy also joined to ir-lab
ir-lab    (internal)    : localstack, proxy, lab containers
```

| Check | Result |
| --- | --- |
| Host -> proxy -> LocalStack | `host_http=200` |
| Host `aws --endpoint-url http://127.0.0.1:4596` | works, `exit=0` |
| LocalStack internet egress | `NO_INTERNET (good)` |
| Lab container -> `localstack:4566` by DNS | `REACHABLE` |
| Lab container -> `1.1.1.1:443` | `BLOCKED (good)` |
| Published port bound to | `127.0.0.1:4596` only |

Implementation detail that matters: `docker run --network A --network B` is not
supported. The proxy is started on the edge network and then attached with
`docker network connect`. In Compose this is expressed with `networks: [edge, lab]`.

## 7. Summary table used by the UI

| Lab feature | Label | Reason |
| --- | --- | --- |
| IAM user, key, inline policy CRUD | `REAL` | verified round-trip |
| Access key deactivation | `REAL` | status readable after the change |
| Least-privilege policy analysis | `SIMULATED` | no IAM enforcement in community |
| S3 bucket policy and PAB storage | `REAL` | verified round-trip |
| S3 anonymous access denial | `SIMULATED` | emulator returns 200 regardless |
| S3 "PAB was missing before" claim | `REAL` | explicit delete is observable as an error |
| CloudTrail events | `SIMULATED` | service unavailable in community |
| SSH auth logs, logins, lockout | `REAL` | real sshd output |
| Network restriction via iptables | `REAL` | `NET_ADMIN` verified |
| Evidence hashing | `REAL` | `sha256sum` inside container |
| Host access through loopback proxy | `REAL` | verified end to end |

## 9. A tooling trap worth recording

Early in M2 the backend crashed three times with errors that looked like coding
mistakes:

```text
ImportError: cannot import name 'ClientErro' from 'botocore.exceptions'
NameError: name 'erro' is not defined
```

The cause was not the code. A line-ending normalisation command,
`sed -i "s/\r$//"`, was passed through a shell that dropped the backslash, so it
became `s/r$//` and deleted one trailing letter `r` from **every line of every
file it touched**. `str` became `st`, `error` became `erro`, `ClientError` became
`ClientErro`.

Two things came out of this:

1. `scripts/normalize-eol.sh` now strips CRLF with `tr -d '\r'`, which has no
   regex and therefore no such failure mode. Never use the `sed` form here.
2. `scripts/fix_tokens.py` repairs the known damage explicitly, and
   `scripts/pycheck.sh` compiles every module before an image is built, so a
   corrupted file fails fast with a clear message instead of at container start.

Lesson for the learner, and the reason this is documented rather than quietly
fixed: a security lab must be able to explain *why* something broke. "It works
now" is not an explanation, and a silently patched file teaches nothing.

## 10. Reproducing this document

```bash
cd ~/projects/aws-ir-lab
bash scripts/find-community-tag.sh      # image tag check
bash scripts/capability-probe.sh        # service matrix
bash scripts/iam-debug.sh               # IAM lifecycle
bash scripts/s3-anon-debug.sh           # S3 anonymous enforcement
bash scripts/ssh-feasibility.sh         # SSH lab feasibility
bash scripts/architecture-validation.sh # network isolation + proxy
bash scripts/m1-acceptance.sh           # skeleton assertions
bash scripts/m2-acceptance.sh           # Mission 01 assertions
```

Each script creates and removes its own resources.
