#!/usr/bin/env bash
# Does community LocalStack 4.9.2 enforce S3 bucket policies for ANONYMOUS (unsigned) requests?
# This decides whether Mission 02 "unauthorized access" tests are REAL or SIMULATED.
set -uo pipefail
EP="http://127.0.0.1:4599"
export AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_DEFAULT_REGION=us-east-1
export AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_PAGER=""
awsx() { aws --endpoint-url "$EP" "$@"; }

docker rm -f ls-s3-debug >/dev/null 2>&1 || true
docker run -d --rm --name ls-s3-debug -p 127.0.0.1:4599:4566 \
  -e SERVICES=s3,iam,sts localstack/localstack:4.9.2 >/dev/null
for _ in $(seq 1 40); do curl -sf "$EP/_localstack/health" >/dev/null && break; sleep 2; done

awsx s3api create-bucket --bucket acme-finance-reports >/dev/null
echo '{"secret":"synthetic-finance-data"}' > /tmp/object.json
awsx s3api put-object --bucket acme-finance-reports --key reports/q4.json --body /tmp/object.json >/dev/null

echo "--- A. anonymous GET with NO bucket policy (expect: denied)"
curl -s -o /dev/null -w "http_status=%{http_code}\n" "$EP/acme-finance-reports/reports/q4.json"

echo "--- B. add a public-read bucket policy"
awsx s3api put-bucket-policy --bucket acme-finance-reports --policy '{
  "Version":"2012-10-17",
  "Statement":[{"Sid":"PublicRead","Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::acme-finance-reports/*"}]
}'
echo "--- C. anonymous GET WITH public policy (expect: 200 if enforced)"
curl -s -o /dev/null -w "http_status=%{http_code}\n" "$EP/acme-finance-reports/reports/q4.json"

echo "--- D. enable Public Access Block, then retry anonymous GET"
awsx s3api put-public-access-block --bucket acme-finance-reports \
  --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
echo "--- E. anonymous GET WITH public policy + PAB (expect: 403 if PAB enforced)"
curl -s -o /dev/null -w "http_status=%{http_code}\n" "$EP/acme-finance-reports/reports/q4.json"

echo "--- F. does PAB block put-bucket-policy of a public policy?"
awsx s3api put-bucket-policy --bucket acme-finance-reports --policy '{
  "Version":"2012-10-17",
  "Statement":[{"Sid":"PublicRead2","Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::acme-finance-reports/*"}]
}' 2>&1 | head -3
echo "exit=$?"

echo "--- G. authenticated GET as any identity (expect: 200)"
awsx s3api get-object --bucket acme-finance-reports --key reports/q4.json /tmp/out.json >/dev/null 2>&1
echo "authenticated_exit=$?"

docker rm -f ls-s3-debug >/dev/null 2>&1
