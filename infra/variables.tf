variable "aws_region" {
  description = "AWS region in which to deploy the watcher. The selected Nova model must be available here."
  type        = string
  default     = "us-east-1"
}

variable "project_name" {
  description = "Short name used for AWS resources."
  type        = string
  default     = "cloud-security-triage-agent"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,31}$", var.project_name))
    error_message = "project_name must be 3-32 lowercase letters, digits, or hyphens and start with a letter."
  }
}

variable "bedrock_enabled" {
  description = "Whether Lambda should call Amazon Bedrock before using local fallback triage."
  type        = bool
  default     = true
}

variable "bedrock_model_id" {
  description = "Amazon Bedrock foundation model ID used for triage."
  type        = string
  default     = "amazon.nova-lite-v1:0"
}

variable "max_findings_per_run" {
  description = "Maximum actionable findings processed by one invocation."
  type        = number
  default     = 25

  validation {
    condition     = var.max_findings_per_run >= 1 && var.max_findings_per_run <= 100
    error_message = "max_findings_per_run must be between 1 and 100."
  }
}

variable "log_level" {
  description = "Lambda application log level."
  type        = string
  default     = "INFO"

  validation {
    condition     = contains(["DEBUG", "INFO", "WARNING", "ERROR"], var.log_level)
    error_message = "log_level must be DEBUG, INFO, WARNING, or ERROR."
  }
}

variable "schedule_expression" {
  description = "EventBridge Scheduler rate or cron expression."
  type        = string
  default     = "rate(30 minutes)"
}

variable "schedule_enabled" {
  description = "Whether the recurring watcher schedule is enabled."
  type        = bool
  default     = true
}

variable "reports_force_destroy" {
  description = "Allow Terraform destroy to remove a non-empty reports bucket. Use only for demos."
  type        = bool
  default     = false
}

variable "tags" {
  description = "Additional tags applied to supported resources."
  type        = map(string)
  default     = {}
}
