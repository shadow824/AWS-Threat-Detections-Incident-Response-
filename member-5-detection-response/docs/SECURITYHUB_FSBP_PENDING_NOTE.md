# Security Hub / FSBP activation note

## Decision
The Member 5 Security Hub integration is disabled by default for this deployment.
Both `member5_enable_security_hub` in the root module and `enable_security_hub`
in the child module default to `false`.

This disables the Member 5 Security Hub account/standard/custom-action resources
and their related Security Hub EventBridge routes. GuardDuty, Detective, Lambda,
the GuardDuty EventBridge route, and the non-disruptive SSM tagging workflow
remain controlled by their own settings.

## Observed issue
During deployment, the AWS Foundational Security Best Practices (FSBP) standards
subscription remained in `PENDING` and Terraform timed out while waiting for
`READY`/`INCOMPLETE`. Attempts included longer create timeouts (3, 10, and,
as reported by the project operator, 20 minutes) without the subscription
reaching a terminal state.

A subsequent Security Hub custom action creation failed with
`InvalidAccessException` stating that the account was not subscribed to
AWS Security Hub CSPM. The custom action therefore could not be created.

## Documentation and re-enable criteria
Record this as an AWS-side Security Hub CSPM / FSBP provisioning limitation
observed during the project deployment, not as a Terraform syntax error.
Do not claim FSBP compliance checks or Security Hub custom-action automation
were operational during this deployment.

Re-enable `member5_enable_security_hub` only after the AWS account owner verifies
that Security Hub CSPM is subscribed and the FSBP standard can reach `READY`
in `us-east-1`. Then review `terraform plan` before applying.

## Important
Disabling this integration in Terraform may plan removal of Security Hub
resources already recorded in the Terraform state. Inspect the plan carefully.
Do not approve an unexpected destroy or changes to Members 1-4.
