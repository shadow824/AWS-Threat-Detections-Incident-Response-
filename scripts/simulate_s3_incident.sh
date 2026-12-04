#!/usr/bin/env bash
# Lab-only S3 incident simulation against YOUR OWN simulation bucket with DUMMY data.
# Usage: simulate_s3_incident.sh <sim-bucket> <expose|attack|contain|cleanup>
# Never run against a bucket that holds real data. Note the UTC time of each phase for the timeline.
set -uo pipefail
B="${1:?sim bucket}"; PHASE="${2:?phase: expose|attack|contain|cleanup}"
URL="https://${B}.s3.amazonaws.com"
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }

case "$PHASE" in
expose)
  echo "$(now) PHASE expose: upload fake data and make the bucket public"
  mkdir -p /tmp/s3sim && cd /tmp/s3sim
  printf 'id,name,card\n1,Test User,0000-0000-0000-0000\n2,Demo User,1111-1111-1111-1111\n' > customers_fake.csv
  dd if=/dev/urandom of=backup_fake.bin bs=1M count=25 2>/dev/null
  aws s3 cp customers_fake.csv "s3://${B}/finance/customers_fake.csv" --only-show-errors
  aws s3 cp backup_fake.bin    "s3://${B}/backups/backup_fake.bin"    --only-show-errors
  aws s3api put-public-access-block --bucket "$B" --public-access-block-configuration \
    BlockPublicAcls=false,IgnorePublicAcls=false,BlockPublicPolicy=false,RestrictPublicBuckets=false
  aws s3api put-bucket-policy --bucket "$B" --policy "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Sid\":\"SimPublicRead\",\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::${B}/*\"}]}" \
    || echo "If this failed, account-level Block Public Access is on: check 'aws s3control get-public-access-block'."
  ;;
attack)
  echo "$(now) PHASE attack: anonymous access, enumeration, large download, plain HTTP"
  curl -s -o /dev/null -w "anon read:   %{http_code}\n" "${URL}/finance/customers_fake.csv"
  for i in $(seq 1 40); do curl -s -o /dev/null "${URL}/guess_${i}.txt"; done; echo "enumeration probes sent (expect 403s)"
  for i in $(seq 1 60); do curl -s -o /dev/null "${URL}/?list-type=2"; done; echo "list requests sent"
  for i in 1 2 3 4 5; do curl -s -o /dev/null "${URL}/backups/backup_fake.bin"; done; echo "5 x 25 MB downloaded"
  curl -s -o /dev/null -w "plain http: %{http_code}\n" "http://${B}.s3.amazonaws.com/finance/customers_fake.csv"
  ;;
contain)
  echo "$(now) PHASE contain: re-enable Block Public Access and remove public policy"
  aws s3api put-public-access-block --bucket "$B" --public-access-block-configuration \
    BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
  aws s3api delete-bucket-policy --bucket "$B"
  curl -s -o /dev/null -w "anon read after containment: %{http_code} (expect 403)\n" "${URL}/finance/customers_fake.csv"
  ;;
cleanup)
  echo "$(now) PHASE cleanup: empty bucket (terraform destroy removes it)"
  aws s3 rm "s3://${B}" --recursive --only-show-errors
  rm -rf /tmp/s3sim
  ;;
*) echo "unknown phase"; exit 1 ;;
esac
