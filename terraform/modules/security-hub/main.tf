resource "aws_securityhub_account" "this" {}

resource "aws_securityhub_organization_admin_account" "this" {
  count            = var.is_delegated_admin ? 1 : 0
  admin_account_id = var.admin_account_id
  depends_on       = [aws_securityhub_account.this]
}

resource "aws_securityhub_organization_configuration" "this" {
  count       = var.is_delegated_admin ? 1 : 0
  auto_enable = true
  depends_on  = [aws_securityhub_organization_admin_account.this]
}

# Security standards
resource "aws_securityhub_standards_subscription" "cis" {
  standards_arn = "arn:aws:securityhub:::ruleset/cis-aws-foundations-benchmark/v/1.4.0"
  depends_on    = [aws_securityhub_account.this]
}

resource "aws_securityhub_standards_subscription" "aws_fsbp" {
  standards_arn = "arn:aws:securityhub:${data.aws_region.current.name}::standards/aws-foundational-security-best-practices/v/1.0.0"
  depends_on    = [aws_securityhub_account.this]
}

resource "aws_securityhub_standards_subscription" "pci_dss" {
  count         = var.enable_pci_dss ? 1 : 0
  standards_arn = "arn:aws:securityhub:${data.aws_region.current.name}::standards/pci-dss/v/3.2.1"
  depends_on    = [aws_securityhub_account.this]
}

# Aggregation across regions
resource "aws_securityhub_finding_aggregator" "this" {
  linking_mode = "ALL_REGIONS"
  depends_on   = [aws_securityhub_account.this]
}

# Custom insight: critical unresolved findings by account
resource "aws_securityhub_insight" "critical_unresolved" {
  filters {
    severity_label {
      comparison = "EQUALS"
      value      = "CRITICAL"
    }
    workflow_status {
      comparison = "NOT_EQUALS"
      value      = "RESOLVED"
    }
    record_state {
      comparison = "EQUALS"
      value      = "ACTIVE"
    }
  }
  group_by_attribute = "AwsAccountId"
  name               = "Critical Unresolved Findings by Account"
  depends_on         = [aws_securityhub_account.this]
}

# EventBridge automation for CRITICAL findings
resource "aws_cloudwatch_event_rule" "critical_findings" {
  name        = "securityhub-critical-findings"
  description = "Route Security Hub CRITICAL findings to response lambda"

  event_pattern = jsonencode({
    source        = ["aws.securityhub"]
    "detail-type" = ["Security Hub Findings - Imported"]
    detail = {
      findings = {
        Severity = { Label = ["CRITICAL"] }
        Workflow  = { Status = ["NEW"] }
        RecordState = ["ACTIVE"]
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "critical_to_lambda" {
  rule      = aws_cloudwatch_event_rule.critical_findings.name
  target_id = "CriticalFindingsLambda"
  arn       = var.response_lambda_arn
}

resource "aws_cloudwatch_event_target" "critical_to_sns" {
  rule      = aws_cloudwatch_event_rule.critical_findings.name
  target_id = "CriticalFindingsSNS"
  arn       = var.alert_sns_topic_arn
}

data "aws_region" "current" {}

output "hub_arn" {
  value = aws_securityhub_account.this.id
}
