# Root Integration Notes

The root calls `./member-5-detection-response/terraform` and passes live references from existing modules. No backend or provider is declared in the child module. The root's S3 backend and AWS provider remain authoritative.

The service flags are added to root `variables.tf` and default to false. To enable a service after reviewing costs and confirming no pre-existing account-level resource, set the matching `member5_enable_*` value in the root tfvars file. `member5_enable_automatic_tagging` controls only the non-disruptive EC2 incident marker workflow.
