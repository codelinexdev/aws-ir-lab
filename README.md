# AWS Security Incident Response Lab

A local, isolated, hands-on incident response training platform.

Everything runs in Docker on WSL2 against a LocalStack emulator. No real AWS
credentials are used, and no request can leave the lab network.

## Honesty rule

Every result shown in the UI carries a label:

- `REAL` - the operation actually happened in the lab and was verified by a read-back.
- `SIMULATED` - the behaviour is modelled because LocalStack Community does not
  enforce it (IAM policy enforcement, S3 anonymous access, CloudTrail).

`docs/capabilities.md` is the source of truth for which is which. It was produced
by running the scripts in `scripts/`, not by reading documentation.

## Status

| Milestone | State |
| --- | --- |
| M0 Preflight and capability probe | done, see `docs/capabilities.md` |
| M1 Skeleton (compose, API, dashboard shell) | done, `scripts/m1-acceptance.sh` passes 13/13 |
| M2 Mission 01 - compromised IAM access key | done, `scripts/m2-acceptance.sh` passes 23/23 |
| M3 Mission 02 - exposed S3 bucket | not started |
| M4 Mission 03 - suspicious SSH activity | not started |
| M5 Restricted lab terminal | not started |
| M6 Dashboard features | not started |
| M7 Scoring and reset | not started |

## Requirements

Verified on WSL2 Ubuntu 24.04.1:

- Docker 29.10.1 with Compose v5.8.1
- AWS CLI 2.40.3 (used by the learner, inside the toolbox container in M5)
- Python 3.12.3, Node 20.20.2 (for local development outside Docker)
- 12 CPU, 16 GB RAM

Docker Desktop must be running before `docker compose up`.

## Quick start

```bash
cd ~/projects/aws-ir-lab
docker compose up -d --build
```

Then:

- Dashboard: <http://127.0.0.1:5173>
- API docs: <http://127.0.0.1:8000/docs>
- API state: <http://127.0.0.1:8000/api/state>
- Emulator from the host: <http://127.0.0.1:4566>

All four ports are bound to `127.0.0.1` only.

## Using the emulator from the host

```bash
export AWS_ACCESS_KEY_ID=test
export AWS_SECRET_ACCESS_KEY=test
export AWS_DEFAULT_REGION=us-east-1
export AWS_CONFIG_FILE=/dev/null
export AWS_SHARED_CREDENTIALS_FILE=/dev/null

aws --endpoint-url http://127.0.0.1:4566 iam list-users
aws --endpoint-url http://127.0.0.1:4566 s3api list-buckets
```

Never omit `--endpoint-url`. Without it the CLI would target real AWS.

## Architecture

```
host 127.0.0.1
  |  published ports (4566, 8000, 5173)
  v
ir-edge (bridge)          : proxy, backend, frontend
  |
  v
lab (internal, no egress) : localstack, proxy, backend, lab targets
```

Why two networks: a container attached only to an `internal` network cannot
publish ports at all, because Docker installs no gateway for it. The `proxy`
container joins both networks, so the host can reach the emulator while the
emulator itself has no internet access. This is verified in
`scripts/architecture-validation.sh`.

## Safety controls

- `backend/app/aws_guard.py` is the only path to AWS. It rejects any endpoint
  whose host is not `localstack`, `localhost`, `127.0.0.1` or `::1`, and any
  credential that looks real (prefixes `AKIA`, `ASIA`, `AIDA`, `AROA`).
- `AWS_CONFIG_FILE` and `AWS_SHARED_CREDENTIALS_FILE` are forced to `/dev/null`,
  and the EC2 metadata endpoint is disabled, so a mounted home directory cannot
  leak a profile in.
- The Docker socket is mounted **read-only**. It becomes writable in M4, when the
  orchestrator needs to create lab containers.
- All published ports bind to loopback.

## Useful commands

```bash
docker compose ps
docker compose logs -f backend
docker compose down            # stop, keep emulator data
docker compose down -v         # stop and wipe emulator data
```

## Verification scripts

```bash
bash scripts/capability-probe.sh        # what the emulator can and cannot do
bash scripts/iam-debug.sh               # IAM lifecycle round-trip
bash scripts/s3-anon-debug.sh           # S3 anonymous access enforcement
bash scripts/ssh-feasibility.sh         # SSH lab feasibility
bash scripts/architecture-validation.sh # network isolation and proxy
bash scripts/m1-acceptance.sh           # M1 end-to-end assertions
```

Each script creates and removes its own resources.
