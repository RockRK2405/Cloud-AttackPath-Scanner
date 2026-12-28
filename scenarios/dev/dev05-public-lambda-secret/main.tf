# Path type 5: Lambda with an over-privileged role -> secrets.
# The function URL needs no authentication; the code itself is a no-op placeholder.

resource "aws_iam_role" "fn" {
  name = "dev05-report-role"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "fn" {
  name = "too-broad"
  role = aws_iam_role.fn.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "*" },
      { Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = "*" }
    ]
  })
}

resource "aws_lambda_function" "report" {
  function_name = "dev05-report-fn"
  role          = aws_iam_role.fn.arn
  runtime       = "python3.12"
  handler       = "index.handler"
  filename      = "${path.module}/noop_lambda.zip"
}

resource "aws_lambda_function_url" "report" {
  function_name      = aws_lambda_function.report.function_name
  authorization_type = "NONE"
}

resource "aws_secretsmanager_secret" "db" {
  name = "dev05-db-credentials"
  tags = { DataClassification = "restricted" }
}

# With authorization_type = "NONE" the URL is only public if the function's resource policy
# also allows anyone to invoke it (Terraform does not add this automatically).
resource "aws_lambda_permission" "public_url" {
  statement_id           = "FunctionURLAllowPublicAccess"
  function_name          = aws_lambda_function.report.function_name
  action                 = "lambda:InvokeFunctionUrl"
  principal              = "*"
  function_url_auth_type = "NONE"
}
