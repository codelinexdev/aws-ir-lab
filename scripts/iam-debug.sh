#!/usr/bin/env bash
# Focused IAM check: does community LocalStack 4.9.2 support user + inline policy + key lifecycle?
set -uo pipefail
EP="http://127.0.0.1:4599"
export AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_DEFAULT_REGION=us-east-1
export AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_PAGER=""
awsx() { aws --endpoint-url "$EP" "$@"; }

docker rm -f ls-iam-debug >/dev/null 2>&1 || true
docker run -d --rm --name ls-iam-debug -p 127.0.0.1:4599:4566 \
  -e SERVICES=iam,s3,sts -e ENFORCE_IAM=1 localstack/localstack:4.9.2 >/dev/null
for _ in $(seq 1 40); do curl -sf "$EP/_localstack/health" >/dev/null && break; sleep 2; done

echo "--- 1. create user"
awsx iam create-user --user-name svc-reporting; echo "exit=$?"

echo "--- 2. get user"
awsx iam get-user --user-name svc-reporting; echo "exit=$?"

echo "--- 3. list users"
awsx iam list-users --query 'Users[].UserName' --output text; echo "exit=$?"

echo "--- 4. put inline policy"
awsx iam put-user-policy --user-name svc-reporting --policy-name s3-read \
  --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":"arn:aws:s3:::acme-finance-reports/*"}]}'
echo "exit=$?"

echo "--- 5. get inline policy"
awsx iam get-user-policy --user-name svc-reporting --policy-name s3-read; echo "exit=$?"

echo "--- 6. create access key"
KEY_JSON=$(awsx iam create-access-key --user-name svc-reporting 2>&1); echo "$KEY_JSON"
KID=$(printf '%s' "$KEY_JSON" | python3 -c 'import sys,json;print(json.load(sys.stdin)["AccessKey"]["AccessKeyId"])' 2>/dev/null)
echo "parsed key id: ${KID:-<none>}"

echo "--- 7. deactivate key"
awsx iam update-access-key --user-name svc-reporting --access-key-id "$KID" --status Inactive; echo "exit=$?"

echo "--- 8. list access keys"
awsx iam list-access-keys --user-name svc-reporting \
  --query 'AccessKeyMetadata[].[AccessKeyId,Status]' --output text; echo "exit=$?"

echo "--- 9. create-user again (idempotency / duplicate handling)"
awsx iam create-user --user-name svc-reporting 2>&1 | head -3; echo "exit=$?"

docker rm -f ls-iam-debug >/dev/null 2>&1
