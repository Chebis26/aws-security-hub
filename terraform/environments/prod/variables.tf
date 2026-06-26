variable "security_alerts_email" { type = string }
variable "quarantine_sg_id" { type = string; default = "" }
variable "is_delegated_admin" { type = bool; default = false }
variable "admin_account_id" { type = string; default = null }
variable "enable_pci_dss" { type = bool; default = false }
