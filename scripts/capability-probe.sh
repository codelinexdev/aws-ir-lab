#!/usr/bin/env bash
# M0 capability probe.
# Runs a throwaway LocalStack container and records what actually works.
# Every result here is evidence, not an assumption.
set -uo pipefail

IMAGE="${IMAGE:-localstack/localstack:4.9.2}"
NAME="ls-capability-probe"
EP="http://127.0.0.1:4599"
export AWS_ACCESS_KEY_ID=test
export AWS_SECRET_ACCESS_KEY=test
export AWS_DEFAULT_REGION=us-east-1
export AWS_CONFIG_FILE=/dev/null
export AWS_SHARED_CREDENTIALS_FILE=/dev/null
export AWS_PAGER=""

awsx() { aws --endpoint-url "$EP" "$@"; }

cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

cleanup
docker run -d --rm --name "$NAME" \
  -p 127.0.0.1:4599:4566 \
  -e SERVICES=iam,s3,sts,cloudtrail \
  -e ENFORCE_IAM=1 \
  -e IAM_SOFT_MODE=0 \
  -e DEBUG=0 \
  "$IMAGE" >/dev/null || { echo "FATAL: container did not start"; exit 1; }

printf 'waiting for LocalStack'
for _ in $(seq 1 60); do
  if curl -sf "$EP/_localstack/health" >/dev/null 2>&1; then printf '\n'; break; fi
  printf '.'; sleep 2
done
curl -sf "$EP/_localstack/health" >/dev/null 2>&1 || { echo "FATAL: not ready"; docker logs "$NAME" | tail -20; exit 1; }

echo
echo "=== service availability (from /_localstack/health) ==="
curl -s "$EP/_localstack/health" | python3 -m json.tool

declare -A RESULT
declare -A NOTE

probe() { # probe <key> <command...>
  local key="$1"; shift
  if out=$("$@" 2>&1); then RESULT[$key]=PASS; NOTE[$key]=$(printf '%s' "$out" | head -c 200 | tr '\n' ' ')
  else RESULT[$key]=FAIL; NOTE[$key]=$(printf '%s' "$out" | grep -o 'An error occurred[^$]*' | head -c 200 | tr '\n' ' '); fi
}

echo "=== IAM ==="
probe iam_create_user   awsx iam create-user --user-name probe-use
probe iam_create_key    awsx iam create-access-key --user-name probe-use
probe iam_put_policy    awsx iam put-user-policy --user-name probe-user --policy-name probe-policy --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:ListAllMyBuckets","Resource":"*"}]}'
probe iam_get_policy    awsx iam get-user-policy --user-name probe-user --policy-name probe-policy
probe iam_deactivate    awsx iam update-access-key --user-name probe-user --access-key-id "$(awsx iam list-access-keys --user-name probe-user --query 'AccessKeyMetadata[0].AccessKeyId' --output text 2>/dev/null)" --status Inactive
probe iam_list_keys     awsx iam list-access-keys --user-name probe-use

echo "=== S3 ==="
probe s3_create_bucket  awsx s3api create-bucket --bucket probe-bucket
probe s3_put_policy     awsx s3api put-bucket-policy --bucket probe-bucket --policy '{"Version":"2012-10-17","Statement":[{"Sid":"PublicRead","Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::probe-bucket/*"}]}'
probe s3_get_policy     awsx s3api get-bucket-policy --bucket probe-bucket
probe s3_put_pab        awsx s3api put-public-access-block --bucket probe-bucket --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
probe s3_get_pab        awsx s3api get-public-access-block --bucket probe-bucket

echo "=== IAM enforcement (the important one) ==="
awsx iam create-user --user-name probe-nobody >/dev/null 2>&1
NOBODY_KEY=$(awsx iam create-access-key --user-name probe-nobody --query 'AccessKey.AccessKeyId' --output text 2>/dev/null)
NOBODY_SECRET=$(awsx iam create-access-key --user-name probe-nobody --query 'AccessKey.SecretAccessKey' --output text 2>/dev/null)
if [ -n "${NOBODY_KEY:-}" ] && [ "$NOBODY_KEY" != "None" ]; then
  if AWS_ACCESS_KEY_ID="$NOBODY_KEY" AWS_SECRET_ACCESS_KEY="$NOBODY_SECRET" \
     aws --endpoint-url "$EP" s3api list-buckets >/dev/null 2>&1; then
    RESULT[enforce_iam]=FAIL
    NOTE[enforce_iam]="user without any policy was ALLOWED to list buckets - enforcement inactive"
  else
    RESULT[enforce_iam]=PASS
    NOTE[enforce_iam]="user without any policy was DENIED - enforcement active"
  fi
else
  RESULT[enforce_iam]=SKIP
  NOTE[enforce_iam]="could not mint a second access key for the enforcement test"
fi

echo "=== CloudTrail ==="
probe cloudtrail_describe awsx cloudtrail describe-trails
probe cloudtrail_lookup   awsx cloudtrail lookup-events --max-results 5

echo
echo "=== SUMMARY ==="
printf '%-24s %-6s %s\n' "CHECK" "RESULT" "DETAIL"
for k in "${!RESULT[@]}"; do printf '%-24s %-6s %s\n' "$k" "${RESULT[$k]}" "${NOTE[$k]:0:110}"; done | sort
