# Unresolvable condition: the admin role requires MFA. Whether stolen keys come with MFA
# cannot be decided statically, so the path must be reported as "possible", not dropped.

resource "aws_iam_user" "oncall" {
  name = "dev07-oncall"
}

resource "aws_iam_user_policy" "oncall" {
  name = "assume-admin"
  user = aws_iam_user.oncall.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Resource = "arn:aws:iam::${local.account_id}:role/dev07-admin" }]
  })
}

resource "aws_iam_role" "admin" {
  name = "dev07-admin"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${local.account_id}:user/dev07-oncall" }
      Action    = "sts:AssumeRole"
      Condition = { Bool = { "aws:MultiFactorAuthPresent" = "true" } }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "admin" {
  role       = aws_iam_role.admin.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
