# Look-alike for path type 3: the analyst may call sts:AssumeRole on any role, but the admin
# role's trust policy only trusts a Lambda-only automation role that nobody can pass.

resource "aws_iam_user" "analyst" {
  name = "safe04-analyst"
}

resource "aws_iam_user_policy" "analyst" {
  name = "assume-anything"
  user = aws_iam_user.analyst.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Resource = "*" }]
  })
}

resource "aws_iam_role" "automation" {
  name = "safe04-automation"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role" "admin" {
  name = "safe04-admin"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { AWS = "arn:aws:iam::${local.account_id}:role/safe04-automation" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy_attachment" "admin" {
  role       = aws_iam_role.admin.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
