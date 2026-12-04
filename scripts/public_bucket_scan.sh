#!/usr/bin/env bash
# Lists every bucket in the account with its public-exposure indicators (CSV).
# Run in AWS CloudShell / Git Bash / WSL with read-only S3 permissions.
set -uo pipefail

ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
echo "# Account-level Block Public Access:" >&2
aws s3control get-public-access-block --account-id "$ACCOUNT_ID" \
  --query 'PublicAccessBlockConfiguration' --output json >&2 2>/dev/null || echo "  (none configured)" >&2

echo "bucket,all_4_block_public_access_on,policy_is_public,acl_public_grants"
for b in $(aws s3api list-buckets --query 'Buckets[].Name' --output text); do
  bpa=$(aws s3api get-public-access-block --bucket "$b" \
        --query 'PublicAccessBlockConfiguration.[BlockPublicAcls,IgnorePublicAcls,BlockPublicPolicy,RestrictPublicBuckets]' \
        --output text 2>/dev/null | tr '\t' ' ')
  [[ "$bpa" == "True True True True" ]] && all="yes" || all="NO"
  pol=$(aws s3api get-bucket-policy-status --bucket "$b" --query 'PolicyStatus.IsPublic' --output text 2>/dev/null || echo "no-policy")
  acl=$(aws s3api get-bucket-acl --bucket "$b" \
        --query "length(Grants[?Grantee.URI=='http://acs.amazonaws.com/groups/global/AllUsers' || Grantee.URI=='http://acs.amazonaws.com/groups/global/AuthenticatedUsers'])" \
        --output text 2>/dev/null || echo "?")
  echo "$b,$all,$pol,$acl"
done
