#!/usr/bin/env bash
# Does publishing a port work when the container is attached ONLY to an --internal network?
set -uo pipefail

docker rm -f ir-ls3 >/dev/null 2>&1
docker network rm ir-net-probe3 >/dev/null 2>&1
docker network create --internal ir-net-probe3 >/dev/null

echo "--- start localstack on internal network with published port"
docker run -d --name ir-ls3 --network ir-net-probe3 -p 127.0.0.1:4597:4566 \
  -e SERVICES=iam localstack/localstack:4.9.2 >/dev/null
echo "container id: $(docker inspect -f '{{.Id}}' ir-ls3 2>&1 | head -c 12)"

for i in $(seq 1 40); do
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 http://127.0.0.1:4597/_localstack/health)
  if [ "$code" = "200" ]; then echo "host reachable after $((i*2))s: HTTP $code"; break; fi
  sleep 2
done
echo "final host status: $(curl -s -o /dev/null -w '%{http_code}' --max-time 2 http://127.0.0.1:4597/_localstack/health)"

echo "--- container state and port bindings"
docker ps -a --filter name=ir-ls3 --format '{{.Status}} | {{.Ports}}'
echo "--- published mapping as Docker sees it"
docker port ir-ls3 2>&1
echo "--- can the container itself answer locally?"
docker exec ir-ls3 sh -c 'curl -s -o /dev/null -w "inside=%{http_code}\n" http://localhost:4566/_localstack/health' 2>&1 | tail -1

docker rm -f ir-ls3 >/dev/null 2>&1
docker network rm ir-net-probe3 >/dev/null 2>&1
