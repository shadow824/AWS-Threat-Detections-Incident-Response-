#!/usr/bin/env bash
# Collects and preserves S3 forensic evidence for one bucket.
# Usage: collect_evidence.sh <source-bucket> <access-log-bucket> <evidence-bucket> <case-id> [cloudtrail-trail-arn]
# Preserve FIRST, contain SECOND (see docs/S3_IR_Playbook.md).
set -uo pipefail

SRC="${1:?source bucket}"; LOGB="${2:?access log bucket}"; EVB="${3:?evidence bucket}"; CASE="${4:?case id}"; TRAIL="${5:-}"
DIR="case_${CASE}"
mkdir -p "$DIR/server_access_logs" "$DIR/config" "$DIR/cloudtrail"

sha() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

echo "[1/6] Server access logs"
aws s3 sync "s3://${LOGB}/${SRC}/" "$DIR/server_access_logs/" --only-show-errors

echo "[2/6] Bucket configuration snapshot"
for call in get-bucket-policy get-bucket-policy-status get-bucket-acl get-public-access-block \
            get-bucket-versioning get-bucket-logging get-bucket-encryption get-bucket-lifecycle-configuration \
            get-bucket-location get-bucket-tagging; do
  aws s3api "$call" --bucket "$SRC" > "$DIR/config/${call}.json" 2> "$DIR/config/${call}.err" || true
done
aws s3api list-object-versions --bucket "$SRC" > "$DIR/config/object_versions.json" 2>/dev/null || true

echo "[3/6] CloudTrail management events (last 90 days) for the bucket"
aws cloudtrail lookup-events --lookup-attributes AttributeKey=ResourceName,AttributeValue="$SRC" \
  --max-results 50 --output json > "$DIR/cloudtrail/lookup_events.json" 2>/dev/null || true
if [[ -n "$TRAIL" ]]; then
  echo "     validating CloudTrail log file integrity"
  aws cloudtrail validate-logs --trail-arn "$TRAIL" \
    --start-time "$(date -u -d '-7 days' +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v-7d +%Y-%m-%dT%H:%M:%SZ)" \
    > "$DIR/cloudtrail/validate_logs.txt" 2>&1 || true
fi

echo "[4/6] Chain of custody record"
{
  echo "case_id:       $CASE"
  echo "source_bucket: $SRC"
  echo "collected_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "collected_by:  $(aws sts get-caller-identity --query Arn --output text)"
  echo "workstation:   $(hostname)"
} > "$DIR/chain_of_custody.txt"

echo "[5/6] SHA-256 manifest"
# chain_of_custody.txt is final at this point and is NOT modified after hashing.
( cd "$DIR" && find . -type f ! -name MANIFEST.sha256 ! -name MANIFEST.sha256.hash | sort | while read -r f; do sha "$f"; done | sed 's#  \./#  #' > MANIFEST.sha256 )
MANIFEST_HASH=$(sha "$DIR/MANIFEST.sha256" | awk '{print $1}')
# The manifest's own hash goes in a separate file that is not part of the manifest.
echo "${MANIFEST_HASH}  MANIFEST.sha256" > "$DIR/MANIFEST.sha256.hash"

echo "[6/6] Upload to evidence bucket (Object Lock applies the default retention)"
aws s3 cp "$DIR" "s3://${EVB}/${CASE}/" --recursive --sse AES256 --only-show-errors
echo "Done. Evidence: s3://${EVB}/${CASE}/   Manifest hash: ${MANIFEST_HASH}"
echo "Record the manifest hash in the forensics report."
