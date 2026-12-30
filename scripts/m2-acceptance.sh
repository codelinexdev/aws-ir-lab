#!/usr/bin/env bash
# Mission 02 acceptance test.
# Drives the mission the way a learner would: seed, investigate, remediate, validate.
set -uo pipefail
API="http://127.0.0.1:8000"
EP="http://127.0.0.1:4566"
export AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_DEFAULT_REGION=us-east-1
export AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_PAGER=""
awsx() { aws --endpoint-url "$EP" "$@"; }

pass=0; fail=0
check() {
  if [ "$2" = "$3" ]; then printf '  PASS  %s\n' "$1"; pass=$((pass+1))
  else printf '  FAIL  %s (expected %s, got %s)\n' "$1" "$3" "$2"; fail=$((fail+1)); fi
}
jq_() { python3 -c "import sys,json;d=json.load(sys.stdin);print($1)" 2>/dev/null; }

BUCKET="acme-finance-reports"

echo "=== 1. reset to a clean starting state ==="
curl -sS -m 30 -X POST "$API/api/missions/m02/reset" -o /tmp/m2seed.json
check "seed reports mission id" "$(jq_ 'd["mission_id"]' < /tmp/m2seed.json)" "m02"
check "seed reports the bucket" "$(jq_ 'd["bucket"]' < /tmp/m2seed.json)" "$BUCKET"
check "seed reports 3 objects" "$(jq_ 'd["object_count"]' < /tmp/m2seed.json)" "3"

echo "=== 2. the bucket and its objects really exist in the emulator ==="
check "bucket is listed" "$(awsx s3api head-bucket --bucket "$BUCKET" >/dev/null 2>&1; echo $?)" "0"
check "3 objects stored" "$(awsx s3api list-objects-v2 --bucket "$BUCKET" --query 'length(Contents)' --output text)" "3"
check "sensitive prefix present" "$(awsx s3api list-objects-v2 --bucket "$BUCKET" --query 'join(`,`,Contents[].Key)' --output text)" "customers/accounts-export.json,finance/payroll-2026.csv,reports/2026-q3-summary.csv"

echo "=== 3. the exposed policy is really stored ==="
STORED_PRINCIPAL=$(awsx s3api get-bucket-policy --bucket "$BUCKET" --query 'Policy' --output text \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["Statement"][0]["Principal"])')
check "stored policy has wildcard principal" "$STORED_PRINCIPAL" "*"

echo "=== 4. validation fails before remediation ==="
curl -sS -m 30 -X POST "$API/api/missions/m02/validate" -o /tmp/m2v1.json
check "not complete yet" "$(jq_ 'd["complete"]' < /tmp/m2v1.json)" "False"
check "bucket_preserved passes" "$(jq_ '[c["passed"] for c in d["checks"] if c["id"]=="bucket_preserved"][0]' < /tmp/m2v1.json)" "True"
check "policy_not_public fails" "$(jq_ '[c["passed"] for c in d["checks"] if c["id"]=="policy_not_public"][0]' < /tmp/m2v1.json)" "False"
check "intended_principal_present fails" "$(jq_ '[c["passed"] for c in d["checks"] if c["id"]=="intended_principal_present"][0]' < /tmp/m2v1.json)" "False"
check "public_access_block fails" "$(jq_ '[c["passed"] for c in d["checks"] if c["id"]=="public_access_block"][0]' < /tmp/m2v1.json)" "False"
echo "  mode of policy_not_public check: $(jq_ '[c["mode"] for c in d["checks"] if c["id"]=="policy_not_public"][0]' < /tmp/m2v1.json)"
echo "  mode of public_access_block check: $(jq_ '[c["mode"] for c in d["checks"] if c["id"]=="public_access_block"][0]' < /tmp/m2v1.json)"

echo "=== 5. the analyser flags the exposure and the missing PAB is observable ==="
curl -sS -m 30 "$API/api/missions/m02" -o /tmp/m2detail.json
check "baseline analysis says anonymous allowed" "$(jq_ 'd["baseline"]["policy_analysis"]["anonymous_allowed"]' < /tmp/m2detail.json)" "True"
check "current analysis has critical finding" "$(jq_ 'sum(1 for f in d["current"]["policy_analysis"]["findings"] if f["severity"]=="critical")' < /tmp/m2detail.json)" "1"
check "current policy matches the stored one" "$(jq_ 'd["current"]["policy_document"]["Statement"][0]["Principal"]' < /tmp/m2detail.json)" "*"
check "objects include data beyond reports/" "$(jq_ 'any("reports/" not in k for k in d["current"]["objects"])' < /tmp/m2detail.json)" "True"
check "PAB read errors (missing is measured)" "$(jq_ '"error" in d["current"]["public_access_block"]' < /tmp/m2detail.json)" "True"

echo "=== 6. learner remediates: replace the policy ==="
awsx s3api put-bucket-policy --bucket "$BUCKET" --policy '{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowReportingRoleRead",
      "Effect": "Allow",
      "Principal": {"AWS": "arn:aws:iam::000000000000:user/svc-reporting"},
      "Action": ["s3:GetObject"],
      "Resource": "arn:aws:s3:::acme-finance-reports/reports/*"
    }
  ]
}' >/dev/null
check "stored principal is now svc-reporting" "$(awsx s3api get-bucket-policy --bucket "$BUCKET" --query 'Policy' --output text \
  | python3 -c 'import sys,json;p=json.load(sys.stdin)["Statement"][0]["Principal"]["AWS"];print("svc-reporting" in p)')" "True"

echo "=== 7. learner remediates: enable Public Access Block ==="
awsx s3api put-public-access-block --bucket "$BUCKET" \
  --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true >/dev/null
check "emulator reports BlockPublicPolicy=true" "$(awsx s3api get-public-access-block --bucket "$BUCKET" --query 'PublicAccessBlockConfiguration.BlockPublicPolicy' --output text)" "True"

echo "=== 8. validation now passes ==="
curl -sS -m 30 -X POST "$API/api/missions/m02/validate" -o /tmp/m2v2.json
check "mission complete" "$(jq_ 'd["complete"]' < /tmp/m2v2.json)" "True"
check "all four checks pass" "$(jq_ 'd["passed"]' < /tmp/m2v2.json)" "4"
check "analyser no longer flags anonymous access" "$(jq_ 'd["current"]["policy_analysis"]["anonymous_allowed"]' < /tmp/m2v2.json)" "False"

echo "=== 9. deleting the policy entirely is not a remediation ==="
awsx s3api delete-bucket-policy --bucket "$BUCKET" >/dev/null
curl -sS -m 30 -X POST "$API/api/missions/m02/validate" -o /tmp/m2v3.json
check "policy_not_public fails without a policy" "$(jq_ '[c["passed"] for c in d["checks"] if c["id"]=="policy_not_public"][0]' < /tmp/m2v3.json)" "False"
check "intended_principal_present fails without a policy" "$(jq_ '[c["passed"] for c in d["checks"] if c["id"]=="intended_principal_present"][0]' < /tmp/m2v3.json)" "False"

echo "=== 10. reset restores the broken starting state ==="
curl -sS -m 30 -X POST "$API/api/missions/m02/reset" -o /tmp/m2seed2.json
check "wildcard principal restored" "$(awsx s3api get-bucket-policy --bucket "$BUCKET" --query 'Policy' --output text \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["Statement"][0]["Principal"])')" "*"
check "PAB missing again" "$(awsx s3api get-public-access-block --bucket "$BUCKET" 2>&1 | grep -c NoSuchPublicAccessBlockConfiguration)" "1"
curl -sS -m 30 -X POST "$API/api/missions/m02/validate" -o /tmp/m2v4.json
check "reset mission is unsolved" "$(jq_ 'd["complete"]' < /tmp/m2v4.json)" "False"

echo "=== 11. the dashboard state reflects the seeded bucket ==="
curl -sS -m 30 "$API/api/state" -o /tmp/m2state.json
check "state lists the bucket" "$(jq_ 'any(b["name"]=="'"$BUCKET"'" for b in d["s3"]["buckets"])' < /tmp/m2state.json)" "True"
check "state lists the mission" "$(jq_ 'any(m["id"]=="m02" for m in d["missions"])' < /tmp/m2state.json)" "True"

echo
echo "RESULT: ${pass} passed, ${fail} failed"
[ "$fail" -eq 0 ] || exit 1
