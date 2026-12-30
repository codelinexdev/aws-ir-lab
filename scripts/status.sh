#!/usr/bin/env bash
# Health check for the running stack. Prints one line per item.
set -uo pipefail
printf '%-14s %s\n' "CONTAINER" "STATUS"
docker ps --filter name=ir- --format '{{.Names}}	{{.Status}}' | while IFS=$'\t' read -r n s; do
  printf '%-14s %s\n' "$n" "$s"
done
echo
printf 'api_state_http=%s\n' "$(curl -sS -m 10 -o /dev/null -w '%{http_code}' http://127.0.0.1:8000/api/state)"
printf 'api_health_http=%s\n' "$(curl -sS -m 10 -o /dev/null -w '%{http_code}' http://127.0.0.1:8000/health)"
printf 'ui_http=%s\n' "$(curl -sS -m 10 -o /dev/null -w '%{http_code}' http://127.0.0.1:5173/)"
printf 'vite_api_proxy_http=%s\n' "$(curl -sS -m 10 -o /dev/null -w '%{http_code}' http://127.0.0.1:5173/api/state)"
printf 'emulator_http=%s\n' "$(curl -sS -m 10 -o /dev/null -w '%{http_code}' http://127.0.0.1:4566/_localstack/health)"
