#!/usr/bin/env bash
# Final M0 check: internal network isolation + LocalStack reachable between containers.
set -uo pipefail
NET="ir-net-probe"

cleanup() {
  docker rm -f ir-ls ir-client >/dev/null 2>&1
  docker network rm "$NET" >/dev/null 2>&1
}
trap cleanup EXIT
cleanup

echo "--- 1. create internal network"
docker network create --internal "$NET" >/dev/null && echo "created"

echo "--- 2. LocalStack on the internal network"
docker run -d --rm --name ir-ls --network "$NET" --network-alias localstack \
  -e SERVICES=iam,s3,sts localstack/localstack:4.9.2 >/dev/null
printf 'waiting for localstack'
for _ in $(seq 1 45); do
  if docker exec ir-ls curl -sf http://localhost:4566/_localstack/health >/dev/null 2>&1; then printf ' ready\n'; break; fi
  printf '.'; sleep 2
done

echo "--- 3. client container can reach localstack:4566"
docker run --rm --network "$NET" alpine:3.20 sh -c 'nc -z localstack 4566 && echo REACHABLE || echo UNREACHABLE'

echo "--- 4. client container has NO internet (internal network)"
docker run --rm --network "$NET" alpine:3.20 sh -c '
  if nc -z -w 3 1.1.1.1 443 2>/dev/null; then echo "INTERNET_OK (bad)"; else echo "NO_INTERNET (good)"; fi
  if wget -q -T 3 -O /dev/null http://example.com 2>/dev/null; then echo "HTTP_OK (bad)"; else echo "NO_HTTP (good)"; fi'

echo "--- 5. DNS resolution of docker service name works"
docker run --rm --network "$NET" alpine:3.20 sh -c 'nslookup localstack 2>/dev/null | tail -3 || getent hosts localstack'

echo "--- 6. does the host still reach LocalStack when published to 127.0.0.1?"
docker rm -f ir-ls2 >/dev/null 2>&1
docker run -d --rm --name ir-ls2 --network "$NET" -p 127.0.0.1:4598:4566 \
  -e SERVICES=iam localstack/localstack:4.9.2 >/dev/null
sleep 12
curl -s -o /dev/null -w "host_to_localstack_http=%{http_code}\n" http://127.0.0.1:4598/_localstack/health
echo "--- 7. but LocalStack is NOT reachable on a public interface"
curl -s -o /dev/null -w "via_lan_ip_http=%{http_code}\n" --max-time 3 "http://$(hostname -I | awk '{print $1}'):4598/_localstack/health" || echo "blocked (good)"
