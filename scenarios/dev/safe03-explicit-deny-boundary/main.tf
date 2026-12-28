# Look-alikes for path types 2 and 4:
# (a) the CI user has PassRole on * and RunInstances, but an explicit Deny blocks passing the admin role;
# (b) the developer may write inline policies on itself, but its permissions boundary only allows S3 reads.

resource "aws_iam_user" "ci" {
  name = "safe03-ci-user"
}

resource "aws_iam_user_policy" "ci" {
  name = "ci-launch-instances"
  user = aws_iam_user.ci.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["ec2:RunInstances", "iam:PassRole"], Resource = "*" },
      { Sid = "NeverPassAdmin", Effect = "Deny", Action = "iam:PassRole", Resource = "arn:aws:iam::${local.account_id}:role/safe03-admin-role" }
    ]
  })
}

resource "aws_iam_role" "admin" {
  name = "safe03-admin-role"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy_attachment" "admin" {
  role       = aws_iam_role.admin.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

resource "aws_iam_instance_profile" "admin" {
  name = "safe03-admin-profile"
  role = aws_iam_role.admin.name
}

resource "aws_iam_policy" "boundary" {
  name = "safe03-s3-read-boundary"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["s3:GetObject", "s3:ListBucket"], Resource = "*" }]
  })
}

resource "aws_iam_user" "developer" {
  name                 = "safe03-developer"
  permissions_boundary = "arn:aws:iam::${local.account_id}:policy/safe03-s3-read-boundary"
  depends_on           = [aws_iam_policy.boundary]
}

resource "aws_iam_user_policy" "developer" {
  name = "self-service"
  user = aws_iam_user.developer.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "iam:PutUserPolicy", Resource = "arn:aws:iam::${local.account_id}:user/safe03-developer" }]
  })
}
