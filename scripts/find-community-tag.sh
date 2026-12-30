#!/usr/bin/env bash
# M0 helper: find the newest LocalStack image tag that starts without LOCALSTACK_AUTH_TOKEN.
# Tries a short list of candidate tags newest-first, each with a hard timeout.
set -uo pipefail

IMAGE_REPO="localstack/localstack"
CANDIDATES=(
  "2025.12.0" "2025.11.0" "2025.10.0" "2025.9.0" "2025.8.0"
  "4.9.2" "4.9.1" "4.9.0" "4.8.1" "4.7.0" "4.6.0"
)

log() { printf '%s\n' "$*"; }

for tag in "${CANDIDATES[@]}"; do
  log "==> trying ${IMAGE_REPO}:${tag}"
  if ! docker pull "${IMAGE_REPO}:${tag}" >/dev/null 2>&1; then
    log "    pull failed (tag may not exist) - skipping"
    continue
  fi

  out=$(timeout 90 docker run --rm -e SERVICES=iam,s3 "${IMAGE_REPO}:${tag}" 2>&1 | head -40)

  if printf '%s' "$out" | grep -qi 'License activation failed\|LOCALSTACK_AUTH_TOKEN'; then
    log "    requires auth token - skipping"
    continue
  fi

  if printf '%s' "$out" | grep -qi 'Ready\.\|LocalStack version'; then
    log "    OK: starts without auth token"
    log "COMMUNITY_TAG=${tag}"
    exit 0
  fi

  log "    inconclusive output - skipping"
  printf '%s\n' "$out" | head -10
done

log "No candidate tag started without an auth token."
exit 1
