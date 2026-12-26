mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111122223333" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_data "aws_region" {
    defaults = { region = "us-east-1" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::111122223333:role/mock" }
  }
  mock_resource "aws_dynamodb_table" {
    defaults = { arn = "arn:aws:dynamodb:us-east-1:111122223333:table/findings" }
  }
  mock_resource "aws_s3_bucket" {
    defaults = { arn = "arn:aws:s3:::reports" }
  }
  mock_resource "aws_cloudwatch_log_group" {
    defaults = { arn = "arn:aws:logs:us-east-1:111122223333:log-group:agent" }
  }
  mock_resource "aws_lambda_function" {
    defaults = { arn = "arn:aws:lambda:us-east-1:111122223333:function:mock" }
  }
}

# Only policy documents need real rendering, so override them with valid JSON.
override_data {
  target = data.aws_iam_policy_document.lambda_assume_role
  values = { json = "{}" }
}
override_data {
  target = data.aws_iam_policy_document.lambda_execution
  values = { json = "{}" }
}
override_data {
  target = data.aws_iam_policy_document.scheduler_assume_role
  values = { json = "{}" }
}
override_data {
  target = data.aws_iam_policy_document.scheduler
  values = { json = "{}" }
}
override_data {
  target = data.aws_iam_policy_document.reports_bucket
  values = { json = "{}" }
}

# There is no variables block here on purpose: these tests check the real defaults, so an
# ignored local *.tfvars file can change the results on your computer.

run "secure_defaults" {
  command = apply

  assert {
    condition     = aws_lambda_function.agent.handler == "triage_agent.app.lambda_handler" && aws_lambda_function.agent.reserved_concurrent_executions == 1
    error_message = "The watcher must use the packaged handler and never overlap itself."
  }
  assert {
    condition = alltrue([
      aws_s3_bucket_public_access_block.reports.block_public_acls,
      aws_s3_bucket_public_access_block.reports.block_public_policy,
      aws_s3_bucket_public_access_block.reports.ignore_public_acls,
      aws_s3_bucket_public_access_block.reports.restrict_public_buckets,
    ])
    error_message = "The reports bucket must block all public access."
  }
  assert {
    condition     = aws_s3_bucket.reports.force_destroy == false
    error_message = "Reports must be protected from accidental deletion by default."
  }
  assert {
    condition = jsonencode({
      for s in data.aws_iam_policy_document.lambda_execution.statement : s.sid => {
        actions   = sort(s.actions)
        resources = sort(s.resources)
      }
      }) == jsonencode({
      ReadActionableFindings = {
        actions   = ["dynamodb:Query"]
        resources = ["arn:aws:dynamodb:us-east-1:111122223333:table/findings/index/status-created-at-index"]
      }
      UpdateTriageState = {
        actions   = ["dynamodb:UpdateItem"]
        resources = ["arn:aws:dynamodb:us-east-1:111122223333:table/findings"]
      }
      WriteReports = {
        actions   = ["s3:PutObject"]
        resources = ["arn:aws:s3:::reports/reports/*"]
      }
      InvokeSelectedBedrockModel = {
        actions   = ["bedrock:InvokeModel"]
        resources = ["arn:aws:bedrock:us-east-1::foundation-model/amazon.nova-lite-v1:0"]
      }
      WriteFunctionLogs = {
        actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        resources = ["arn:aws:logs:us-east-1:111122223333:log-group:agent:*"]
      }
    })
    error_message = "The function role must allow exactly the documented actions and resources."
  }
  assert {
    condition = (
      one(data.aws_iam_policy_document.scheduler.statement).actions == toset(["lambda:InvokeFunction"]) &&
      one(data.aws_iam_policy_document.scheduler.statement).resources == toset([aws_lambda_function.agent.arn]) &&
      one(one(data.aws_iam_policy_document.scheduler_assume_role.statement).condition).values == tolist(["111122223333"])
    )
    error_message = "The Scheduler role must invoke only this function, for this account."
  }
  assert {
    condition     = one(data.aws_iam_policy_document.reports_bucket.statement).effect == "Deny" && one(one(data.aws_iam_policy_document.reports_bucket.statement).condition).variable == "aws:SecureTransport"
    error_message = "The reports bucket must refuse requests without TLS."
  }
}

run "bedrock_disabled_removes_model_access" {
  command = apply

  variables {
    bedrock_enabled = false
  }

  assert {
    condition     = length([for s in data.aws_iam_policy_document.lambda_execution.statement : s if contains(s.actions, "bedrock:InvokeModel")]) == 0
    error_message = "Without Bedrock, the function must not be able to invoke a model."
  }
}

run "schedule_can_be_paused" {
  command = plan

  variables {
    schedule_enabled = false
  }

  assert {
    condition     = aws_scheduler_schedule.agent.state == "DISABLED"
    error_message = "schedule_enabled = false must pause the watcher."
  }
}

run "rejects_wildcard_model" {
  command = plan

  variables {
    bedrock_model_id = "*"
  }

  expect_failures = [var.bedrock_model_id]
}

run "rejects_inference_profile" {
  command = plan

  variables {
    bedrock_model_id = "us.amazon.nova-lite-v1:0"
  }

  expect_failures = [var.bedrock_model_id]
}

run "rejects_fractional_batch" {
  command = plan

  variables {
    max_findings_per_run = 1.5
  }

  expect_failures = [var.max_findings_per_run]
}

run "rejects_unbounded_runs" {
  command = plan

  variables {
    max_findings_per_run = 101
  }

  expect_failures = [var.max_findings_per_run]
}
