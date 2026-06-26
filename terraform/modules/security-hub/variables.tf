variable "is_delegated_admin" { type = bool; default = false }
variable "admin_account_id" { type = string; default = null }
variable "enable_pci_dss" { type = bool; default = false }
variable "response_lambda_arn" { type = string }
variable "alert_sns_topic_arn" { type = string }
variable "tags" { type = map(string); default = {} }
