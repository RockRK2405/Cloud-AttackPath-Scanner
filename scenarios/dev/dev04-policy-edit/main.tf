# Path type 4: IAM policy-edit permission -> admin.
# (a) a developer may write inline policies on their own user;
# (b) an intern can assume a maintenance role that may publish a new version of its own policy.

resource "aws_iam_user" "developer" {
  name = "dev04-developer"
}

resource "aws_iam_user_policy" "developer" {
  name = "self-service"
  user = aws_iam_user.developer.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["iam:PutUserPolicy", "iam:GetUser"], Resource = "arn:aws:iam::${local.account_id}:user/dev04-developer" }
    ]
  })
}

resource "aws_iam_user" "intern" {
  name = "dev04-intern"
}

resource "aws_iam_user_policy" "intern" {
  name = "assume-maintenance"
  user = aws_iam_user.intern.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Resource = "arn:aws:iam::${local.account_id}:role/dev04-maintenance" }]
  })
}

resource "aws_iam_role" "maintenance" {
  name = "dev04-maintenance"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { AWS = "arn:aws:iam::${local.account_id}:user/dev04-intern" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_policy" "maintenance" {
  name = "dev04-maintenance-policy"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["iam:CreatePolicyVersion", "iam:GetPolicy"], Resource = "arn:aws:iam::${local.account_id}:policy/dev04-maintenance-policy" },
      { Effect = "Allow", Action = "s3:ListAllMyBuckets", Resource = "*" }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "maintenance" {
  role       = aws_iam_role.maintenance.name
  policy_arn = aws_iam_policy.maintenance.arn
}
