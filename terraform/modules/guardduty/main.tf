resource "aws_guardduty_detector" "this" {
  enable = true

  datasources {
    s3_logs {
      enable = true
    }
    kubernetes {
      audit_logs {
        enable = true
      }
    }
    malware_protection {
      scan_ec2_instance_with_findings {
        ebs_volumes {
          enable = true
        }
      }
    }
  }

  finding_publishing_frequency = var.finding_publishing_frequency

  tags = var.tags
}

resource "aws_guardduty_organization_admin_account" "this" {
  count            = var.is_delegated_admin ? 1 : 0
  admin_account_id = var.admin_account_id
}

resource "aws_guardduty_organization_configuration" "this" {
  count       = var.is_delegated_admin ? 1 : 0
  auto_enable_organization_members = "ALL"
  detector_id = aws_guardduty_detector.this.id

  datasources {
    s3_logs { auto_enable = true }
    kubernetes { audit_logs { enable = true } }
    malware_protection {
      scan_ec2_instance_with_findings {
        ebs_volumes { auto_enable = true }
      }
    }
  }
}

# Threat intel feed from S3
resource "aws_guardduty_threatintelset" "custom" {
  count       = var.threat_intel_s3_uri != null ? 1 : 0
  activate    = true
  detector_id = aws_guardduty_detector.this.id
  format      = "TXT"
  location    = var.threat_intel_s3_uri
  name        = "custom-threat-intel"
}

# EventBridge rule for HIGH/CRITICAL findings
resource "aws_cloudwatch_event_rule" "high_severity" {
  name        = "guardduty-high-severity-findings"
  description = "Capture GuardDuty HIGH and CRITICAL findings"

  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    detail = {
      severity = [{ numeric = [">=", 7] }]
    }
  })
}

resource "aws_cloudwatch_event_target" "lambda_remediation" {
  rule      = aws_cloudwatch_event_rule.high_severity.name
  target_id = "LambdaRemediation"
  arn       = var.remediation_lambda_arn
}

resource "aws_lambda_permission" "guardduty_eventbridge" {
  statement_id  = "AllowGuardDutyEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = var.remediation_lambda_arn
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.high_severity.arn
}

resource "aws_cloudwatch_event_target" "sns_alert" {
  rule      = aws_cloudwatch_event_rule.high_severity.name
  target_id = "SNSAlert"
  arn       = var.alert_sns_topic_arn

  input_transformer {
    input_paths = {
      severity    = "$.detail.severity"
      type        = "$.detail.type"
      account     = "$.detail.accountId"
      region      = "$.region"
      description = "$.detail.description"
    }
    input_template = "\"GuardDuty ALERT [<severity>] in account <account> (<region>): <type> - <description>\""
  }
}

output "detector_id" {
  value = aws_guardduty_detector.this.id
}
