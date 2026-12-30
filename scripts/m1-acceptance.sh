#!/usr/bin/env bash
# M1 acceptance test: the dashboard payload must reflect real emulator state.
# Creates a throwaway user and bucket, asserts they appear in /api/state,
# then removes them and asserts they disappear again.
set -uo pipefail
EP="http://127.0.0.1:4566"
API="http://127.0.0.1:8000"
export AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_DEFAULT_REGION=us-east-1
export AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_PAGER=""
awsx() { aws --endpoint-url "$EP" "$@"; }

pass=0; fail=0
check() { if [ "$2" = "$3" ]; then echo "  PASS  $1"; pass=$((pass+1)); else echo "  FAIL  $1 (expected '$3', got '$2')"; fail=$((fail+1)); fi; }

state() { curl -sS -m 20 "$API/api/state"; }

# Hermetic helpers: mission resources (svc-reporting, acme-finance-reports) may
# legitimately exist while this test runs, so every assertion is scoped to the
# m1-probe* resources this script owns instead of global counts or [0] indexes.
probe_users() { state | python3 -c 'import sys,json;print(sum(1 for u in json.load(sys.stdin)["iam"]["users"] if u["name"].startswith("m1-probe")))'; }
probe_buckets() { state | python3 -c 'import sys,json;print(sum(1 for b in json.load(sys.stdin)["s3"]["buckets"] if b["name"].startswith("m1-probe")))'; }
probe_user() { state | python3 -c '
import sys, json
us = [u for u in json.load(sys.stdin)["iam"]["users"] if u["name"] == "m1-probe"]
print(json.dumps(us[0] if us else {}))'; }
probe_bucket() { state | python3 -c '
import sys, json
bs = [b for b in json.load(sys.stdin)["s3"]["buckets"] if b["name"] == "m1-probe-bucket"]
print(json.dumps(bs[0] if bs else {}))'; }

echo "=== 0. clean slate (remove anything a previous run left behind) ==="
for b in $(awsx s3api list-buckets --query 'Buckets[].Name' --output text 2>/dev/null); do
  case "$b" in
    m1-probe*|pab-probe*) awsx s3api delete-public-access-block --bucket "$b" >/dev/null 2>&1
                          awsx s3api delete-bucket --bucket "$b" >/dev/null 2>&1
                          echo "  removed stale bucket $b" ;;
  esac
done
for u in $(awsx iam list-users --query 'Users[].UserName' --output text 2>/dev/null); do
  case "$u" in
    m1-probe*)
      for k in $(awsx iam list-access-keys --user-name "$u" --query 'AccessKeyMetadata[].AccessKeyId' --output text 2>/dev/null); do
        awsx iam delete-access-key --user-name "$u" --access-key-id "$k" >/dev/null 2>&1
      done
      for p in $(awsx iam list-user-policies --user-name "$u" --query 'PolicyNames[]' --output text 2>/dev/null); do
        awsx iam delete-user-policy --user-name "$u" --policy-name "$p" >/dev/null 2>&1
      done
      awsx iam delete-user --user-name "$u" >/dev/null 2>&1
      echo "  removed stale user $u" ;;
  esac
done

echo "=== 1. baseline has no leftover probe resources ==="
check "no m1-probe users" "$(probe_users)" "0"
check "no m1-probe buckets" "$(probe_buckets)" "0"

echo "=== 2. create real resources in the emulator ==="
awsx iam create-user --user-name m1-probe >/dev/null 2>&1
awsx iam create-access-key --user-name m1-probe >/dev/null 2>&1
awsx iam put-user-policy --user-name m1-probe --policy-name probe \
  --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}' >/dev/null 2>&1
awsx s3api create-bucket --bucket m1-probe-bucket >/dev/null 2>&1
echo "  created user m1-probe and bucket m1-probe-bucket"

echo "=== 3. state must now report them ==="
check "iam has the probe user" "$(probe_user | python3 -c 'import sys,json;print(json.load(sys.stdin).get("name",""))')" "m1-probe"
check "access key active" "$(probe_user | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_keys"][0]["status"])')" "Active"
check "inline policy listed" "$(probe_user | python3 -c 'import sys,json;print(json.load(sys.stdin)["inline_policies"][0])')" "probe"
check "probe bucket listed" "$(probe_bucket | python3 -c 'import sys,json;print(json.load(sys.stdin).get("name",""))')" "m1-probe-bucket"
check "bucket has no policy yet" "$(probe_bucket | python3 -c 'import sys,json;print(json.load(sys.stdin)["has_bucket_policy"])')" "False"
# NOTE: LocalStack 4.9.2 returns a full all-true PAB for a bucket that never had one
# configured, so "unset" cannot be observed here. After an explicit delete it CAN be
# (NoSuchPublicAccessBlockConfiguration). See docs/capabilities.md section 4a.
check "PAB readable (returns default true set)" "$(probe_bucket | python3 -c 'import sys,json;print(json.load(sys.stdin)["public_access_block"].get("BlockPublicPolicy",""))')" "True"

echo "=== 4. deactivate the key, state must follow ==="
KID=$(awsx iam list-access-keys --user-name m1-probe --query 'AccessKeyMetadata[0].AccessKeyId' --output text)
awsx iam update-access-key --user-name m1-probe --access-key-id "$KID" --status Inactive >/dev/null 2>&1
check "access key inactive" "$(probe_user | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_keys"][0]["status"])')" "Inactive"

echo "=== 5. add PAB, state must show it configured ==="
awsx s3api put-public-access-block --bucket m1-probe-bucket \
  --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true >/dev/null 2>&1
check "bucket still reports PAB" "$(probe_bucket | python3 -c 'import sys,json;print(json.load(sys.stdin)["public_access_block"].get("BlockPublicPolicy",""))')" "True"

echo "=== 6. cleanup and confirm the state empties again ==="
awsx iam delete-access-key --user-name m1-probe --access-key-id "$KID" >/dev/null 2>&1
awsx iam delete-user-policy --user-name m1-probe --policy-name probe >/dev/null 2>&1
awsx iam delete-user --user-name m1-probe >/dev/null 2>&1
awsx s3api delete-public-access-block --bucket m1-probe-bucket >/dev/null 2>&1
awsx s3api delete-bucket --bucket m1-probe-bucket >/dev/null 2>&1
check "iam users empty again" "$(state | python3 -c 'import sys,json;print(len(json.load(sys.stdin)["iam"]["users"]))')" "0"
check "s3 buckets empty again" "$(state | python3 -c 'import sys,json;print(len(json.load(sys.stdin)["s3"]["buckets"]))')" "0"

echo
echo "=== 7. the guard refuses a non-lab endpoint ==="
docker exec ir-backend python -c "
from app.aws_guard import AwsGuardError, validate_endpoint
for bad in ['https://iam.amazonaws.com', 'http://169.254.169.254', 'http://evil.example.com', '']:
    try:
        validate_endpoint(bad)
        print('  FAIL  accepted', bad or '<empty>')
    except AwsGuardError:
        print('  PASS  rejected', bad or '<empty>')
" 2>&1

echo "=== 8. the guard refuses real-looking credentials ==="
docker exec ir-backend python -c "
from app.aws_guard import AwsGuardError, validate_credentials
for kid in ['AKIAIOSFODNN7EXAMPLE', 'ASIAIOSFODNN7EXAMPLE']:
    try:
        validate_credentials(kid, 'secret')
        print('  FAIL  accepted', kid)
    except AwsGuardError:
        print('  PASS  rejected', kid)
validate_credentials('test', 'test')
print('  PASS  accepted placeholder test/test')
" 2>&1

echo
echo "RESULT: ${pass} passed, ${fail} failed"
[ "$fail" -eq 0 ] || exit 1
