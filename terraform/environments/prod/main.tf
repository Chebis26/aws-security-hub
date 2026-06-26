terraform {
  required_version = ">= 1.7"
  required_providers {
    aws = { source = "hashicorp/aws"; version = "~> 5.0" }
  }
  backend "s3" {
    bucket         = "your-terraform-state-bucket"
    key            = "security-hub/prod/terraform.tfstate"
    region         = "us-east-1"
    encrypt        = true
    dynamodb_table = "terraform-state-lock"
  }
}

provider "aws" { region = "us-east-1" }

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

resource "aws_sns_topic" "security_alerts" {
  name              = "security-alerts"
  kms_master_key_id = "alias/aws/sns"
  tags              = local.tags
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.security_alerts.arn
  protocol  = "email"
  endpoint  = var.security_alerts_email
}

resource "aws_iam_role" "remediation_lambda" {
  name = "security-remediation-lambda"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow"; Principal = { Service = "lambda.amazonaws.com" }; Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy_attachment" "lambda_basic" {
  role       = aws_iam_role.remediation_lambda.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy" "remediation" {
  name = "security-remediation-policy"
  role = aws_iam_role.remediation_lambda.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow"; Action = ["ec2:ModifyInstanceAttribute","ec2:CreateSnapshot","ec2:DescribeInstances"]; Resource = "*" },
      { Effect = "Allow"; Action = ["iam:UpdateAccessKey"]; Resource = "*" },
      { Effect = "Allow"; Action = ["s3:PutBucketPublicAccessBlock"]; Resource = "*" },
      { Effect = "Allow"; Action = ["sns:Publish"]; Resource = aws_sns_topic.security_alerts.arn },
      { Effect = "Allow"; Action = ["securityhub:BatchUpdateFindings"]; Resource = "*" }
    ]
  })
}

data "archive_file" "lambda" {
  type        = "zip"
  source_file = "${path.module}/../../../lambda/incident-response/handler.py"
  output_path = "${path.module}/lambda.zip"
}

resource "aws_lambda_function" "remediation" {
  filename         = data.archive_file.lambda.output_path
  function_name    = "security-incident-response"
  role             = aws_iam_role.remediation_lambda.arn
  handler          = "handler.handler"
  runtime          = "python3.12"
  timeout          = 300
  source_code_hash = data.archive_file.lambda.output_base64sha256

  environment {
    variables = {
      ALERT_TOPIC_ARN  = aws_sns_topic.security_alerts.arn
      QUARANTINE_SG_ID = var.quarantine_sg_id
    }
  }

  tags = local.tags
}

module "guardduty" {
  source                 = "../../modules/guardduty"
  remediation_lambda_arn = aws_lambda_function.remediation.arn
  alert_sns_topic_arn    = aws_sns_topic.security_alerts.arn
  is_delegated_admin     = var.is_delegated_admin
  admin_account_id       = var.admin_account_id
  tags                   = local.tags
}

module "security_hub" {
  source              = "../../modules/security-hub"
  response_lambda_arn = aws_lambda_function.remediation.arn
  alert_sns_topic_arn = aws_sns_topic.security_alerts.arn
  is_delegated_admin  = var.is_delegated_admin
  admin_account_id    = var.admin_account_id
  enable_pci_dss      = var.enable_pci_dss
  tags                = local.tags
}

locals {
  tags = {
    Environment = "Production"
    ManagedBy   = "Terraform"
    Project     = "SecurityHub"
  }
}
