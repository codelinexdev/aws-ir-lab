#!/usr/bin/env bash
# M1 architecture, corrected: the proxy must be on BOTH networks.
set -uo pipefail
cleanup() { docker rm -f ir-ls ir-proxy >/dev/null 2>&1; docker network rm ir-lab ir-edge >/dev/null 2>&1; }
trap cleanup EXIT
cleanup

docker network create --internal ir-lab >/dev/null
docker network create ir-edge >/dev/null

docker run -d --rm --name ir-ls --network ir-lab --network-alias localstack \
  -e SERVICES=iam,s3,sts localstack/localstack:4.9.2 >/dev/null
printf 'waiting for localstack'
for _ in $(seq 1 45); do
  docker exec ir-ls curl -sf http://localhost:4566/_localstack/health >/dev/null 2>&1 && { printf ' ready\n'; break; }
  printf '.'; sleep 2
done

echo "--- proxy starts on ir-edge (publishes to host), then joins ir-lab"
docker run -d --rm --name ir-proxy --network ir-edge \
  -p 127.0.0.1:4596:4566 alpine/socat:latest \
  TCP-LISTEN:4566,fork,reuseaddr TCP:localstack:4566 >/dev/null
docker network connect ir-lab ir-proxy
echo "proxy networks: $(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' ir-proxy)"

printf 'waiting for proxy'
ok=0
for _ in $(seq 1 25); do
  code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 http://127.0.0.1:4596/_localstack/health)
  [ "$code" = "200" ] && { printf ' ok\n'; ok=1; break; }
  printf '.'; sleep 1
done
[ "$ok" = "0" ] && printf ' timeout\n'

echo "--- A. host -> proxy -> localstack"
curl -s -o /dev/null -w "host_http=%{http_code}\n" --max-time 5 http://127.0.0.1:4596/_localstack/health

echo "--- B. real aws cli from the host through the proxy"
AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_DEFAULT_REGION=us-east-1 \
AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null \
  aws --endpoint-url http://127.0.0.1:4596 iam list-users --output text 2>&1 | head -3
echo "aws_exit=$?"

echo "--- C. localstack has no internet egress"
docker exec ir-ls sh -c 'nc -z -w 3 1.1.1.1 443 2>/dev/null && echo "INTERNET_OK (bad)" || echo "NO_INTERNET (good)"'

echo "--- D. proxy is the only edge member; lab members listed"
docker network inspect ir-edge --format 'edge: {{range .Containers}}{{.Name}} {{end}}'
docker network inspect ir-lab  --format 'lab:  {{range .Containers}}{{.Name}} {{end}}'

echo "--- E. lab container reaches localstack by DNS name; no internet"
docker run --rm --network ir-lab alpine:3.20 sh -c '
  nc -z localstack 4566 && echo "lab->localstack REACHABLE"
  nc -z -w 3 1.1.1.1 443 2>/dev/null && echo "lab->internet OPEN (bad)" || echo "lab->internet BLOCKED (good)"'

echo "--- F. is the published port bound to loopback only?"
ss -ltnp 2>/dev/null | grep 4596 || netstat -ltnp 2>/dev/null | grep 4596
