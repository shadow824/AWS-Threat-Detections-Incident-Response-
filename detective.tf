# ---------- Member 5: Investigation ----------
# Amazon Detective builds a behavior graph from GuardDuty, CloudTrail and VPC Flow Logs.
# GuardDuty is defined in guardduty.tf (Member 1).

resource "aws_detective_graph" "ir" {
  tags = {
    Name = "ir-detective-graph"
  }

  depends_on = [aws_guardduty_detector.main]
}