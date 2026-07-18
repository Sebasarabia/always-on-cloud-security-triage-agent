output "reports_bucket_name" {
  description = "S3 bucket containing generated Markdown reports."
  value       = aws_s3_bucket.reports.id
}

output "findings_table_name" {
  description = "DynamoDB table containing findings and triage state."
  value       = aws_dynamodb_table.findings.name
}

output "lambda_function_name" {
  description = "Name of the watcher Lambda function."
  value       = aws_lambda_function.agent.function_name
}

output "schedule_name" {
  description = "Name of the EventBridge Scheduler schedule."
  value       = aws_scheduler_schedule.agent.name
}
