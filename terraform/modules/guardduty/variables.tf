variable "finding_publishing_frequency" {
  type    = string
  default = "FIFTEEN_MINUTES"
}

variable "is_delegated_admin" {
  type    = bool
  default = false
}

variable "admin_account_id" {
  type    = string
  default = null
}

variable "threat_intel_s3_uri" {
  type    = string
  default = null
}

variable "remediation_lambda_arn" {
  type = string
}

variable "alert_sns_topic_arn" {
  type = string
}

variable "tags" {
  type    = map(string)
  default = {}
}
