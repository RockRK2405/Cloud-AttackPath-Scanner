# Path type 2: iam:PassRole + ec2:RunInstances -> higher-privileged role.
# A CI user may launch instances and pass the admin role (via its existing instance profile).

resource "aws_iam_user" "ci" {
  name = "dev02-ci-user"
}

resource "aws_iam_user_policy" "ci" {
  name = "ci-launch-instances"
  user = aws_iam_user.ci.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["ec2:RunInstances", "ec2:DescribeInstances"], Resource = "*" },
      { Effect = "Allow", Action = "iam:PassRole", Resource = "arn:aws:iam::${local.account_id}:role/dev02-admin-role" }
    ]
  })
}

resource "aws_iam_role" "admin" {
  name = "dev02-admin-role"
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
  name = "dev02-admin-profile"
  role = aws_iam_role.admin.name
}
