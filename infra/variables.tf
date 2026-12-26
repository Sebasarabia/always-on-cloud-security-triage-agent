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
  description = "Amazon Bedrock foundation model ID used for triage. Inference profile IDs are not supported."
  type        = string
  default     = "amazon.nova-lite-v1:0"

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9.:-]+$", var.bedrock_model_id)) && !can(regex("^(us|us-gov|eu|apac|global)[.]", var.bedrock_model_id))
    error_message = "bedrock_model_id must be a foundation model ID, not a wildcard, ARN, or inference profile."
  }
}

variable "max_findings_per_run" {
  description = "Maximum actionable findings processed by one invocation."
  type        = number
  default     = 25

  validation {
    condition     = var.max_findings_per_run >= 1 && var.max_findings_per_run <= 100 && floor(var.max_findings_per_run) == var.max_findings_per_run
    error_message = "max_findings_per_run must be a whole number between 1 and 100."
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

variable "reserved_concurrency" {
  description = "Reserved concurrency for the watcher. 1 prevents overlapping runs. Use -1 if the account's Lambda quota is too low to reserve any."
  type        = number
  default     = 1

  validation {
    condition     = contains([-1, 1], var.reserved_concurrency)
    error_message = "reserved_concurrency must be 1 or -1."
  }
}

variable "log_retention_days" {
  description = "Days to keep Lambda logs."
  type        = number
  default     = 14
}

variable "report_retention_days" {
  description = "Days to keep Markdown reports before S3 deletes them."
  type        = number
  default     = 365

  validation {
    condition     = var.report_retention_days >= 1
    error_message = "report_retention_days must be at least 1."
  }
}

variable "alarm_action_arns" {
  description = "ARNs, such as SNS topics, to notify when a run fails. Empty means the alarm notifies nobody."
  type        = list(string)
  default     = []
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
