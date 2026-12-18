variable "region" {
  type    = string
  default = "us-east-1"
}

variable "alert_email" {
  type = string
}

variable "schedule" {
  type    = string
  default = "cron(0 6 * * ? *)"
}

variable "auto_remediate" {
  type        = bool
  default     = false
  description = "Deactivate (never delete) access keys older than the limit."
}

variable "role_allowlist" {
  type        = list(string)
  default     = []
  description = "Role names exempt from the unused-role rule (for example break-glass)."
}
