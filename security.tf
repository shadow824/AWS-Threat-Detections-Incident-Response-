# ---------- Member 5: Detection ----------
# The GuardDuty detector is defined in guardduty.tf (Member 1).
# AWS allows only one detector per region, so it is not duplicated here.

resource "aws_securityhub_account" "ir" {}