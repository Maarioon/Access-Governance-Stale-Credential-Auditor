data "aws_caller_identity" "current" {}

locals {
  bucket_name = "iam-audit-reports-${data.aws_caller_identity.current.account_id}"
}

# ------------------------------------------------------------------ storage + alerts
resource "aws_s3_bucket" "reports" {
  bucket = local.bucket_name
}

resource "aws_s3_bucket_versioning" "reports" {
  bucket = aws_s3_bucket.reports.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "reports" {
  bucket = aws_s3_bucket.reports.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "reports" {
  bucket                  = aws_s3_bucket.reports.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "reports" {
  bucket = aws_s3_bucket.reports.id

  rule {
    id     = "expire-old-reports"
    status = "Enabled"

    filter {
      prefix = "reports/"
    }

    expiration {
      days = 400
    }
  }
}

resource "aws_sns_topic" "security" {
  name = "iam-audit-high-findings"
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.security.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# ------------------------------------------------------------------ lambda
data "archive_file" "auditor" {
  type        = "zip"
  source_dir  = "${path.module}/.."
  output_path = "${path.module}/.build/auditor.zip"
  excludes = [
    "terraform", "tests", "docs", ".git", ".github", ".gitignore", ".editorconfig",
    "README.md", "LICENSE", "__pycache__", ".pytest_cache",
  ]
}

resource "aws_cloudwatch_log_group" "auditor" {
  name              = "/aws/lambda/iam-access-auditor"
  retention_in_days = 90
}

data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "perms" {
  statement {
    sid = "ReadIam"
    actions = [
      "iam:GenerateCredentialReport",
      "iam:GetCredentialReport",
      "iam:ListRoles",
      "iam:GetRole",
      "iam:ListAccessKeys",
    ]
    resources = ["*"]
  }

  statement {
    sid       = "WriteReports"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.reports.arn}/reports/*"]
  }

  statement {
    sid       = "Notify"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.security.arn]
  }

  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.auditor.arn}:*"]
  }

  dynamic "statement" {
    for_each = var.auto_remediate ? [1] : []

    content {
      sid       = "DeactivateKeys"
      actions   = ["iam:UpdateAccessKey"]
      resources = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:user/*"]
    }
  }
}

resource "aws_iam_role" "auditor" {
  name               = "iam-access-auditor"
  assume_role_policy = data.aws_iam_policy_document.trust.json
}

resource "aws_iam_role_policy" "auditor" {
  name   = "auditor"
  role   = aws_iam_role.auditor.id
  policy = data.aws_iam_policy_document.perms.json
}

resource "aws_lambda_function" "auditor" {
  function_name    = "iam-access-auditor"
  role             = aws_iam_role.auditor.arn
  runtime          = "python3.12"
  handler          = "auditor.handler.lambda_handler"
  filename         = data.archive_file.auditor.output_path
  source_code_hash = data.archive_file.auditor.output_base64sha256
  timeout          = 300
  memory_size      = 256

  environment {
    variables = {
      REPORT_BUCKET   = aws_s3_bucket.reports.bucket
      ALERT_TOPIC_ARN = aws_sns_topic.security.arn
      AUTO_REMEDIATE  = tostring(var.auto_remediate)
      ROLE_ALLOWLIST  = join(",", var.role_allowlist)
    }
  }

  depends_on = [aws_cloudwatch_log_group.auditor]
}

# ------------------------------------------------------------------ schedule
resource "aws_cloudwatch_event_rule" "daily" {
  name                = "iam-access-auditor-daily"
  schedule_expression = var.schedule
}

resource "aws_cloudwatch_event_target" "daily" {
  rule = aws_cloudwatch_event_rule.daily.name
  arn  = aws_lambda_function.auditor.arn
}

resource "aws_lambda_permission" "daily" {
  statement_id  = "AllowEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.auditor.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.daily.arn
}

output "report_bucket" {
  value = aws_s3_bucket.reports.bucket
}

output "alert_topic_arn" {
  value = aws_sns_topic.security.arn
}
