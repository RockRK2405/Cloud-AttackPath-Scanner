# adapted from BishopFox/iam-vulnerable (MIT) modules/free-resources/privesc-paths/privesc4-CreateAccessKey.tf + sre.tf

resource "aws_iam_policy" "privesc4-CreateAccessKey" {
  name        = "privesc4-CreateAccessKey"
  path        = "/"
  description = "Allows privesc via iam:CreateAccessKey"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Action = "iam:CreateAccessKey", Effect = "Allow", Resource = "*" }]
  })
}

resource "aws_iam_user" "privesc4-CreateAccessKey-user" {
  name = "privesc4-CreateAccessKey-user"
  path = "/"
}

resource "aws_iam_user_policy_attachment" "privesc4-CreateAccessKey-user-attach-policy" {
  user       = aws_iam_user.privesc4-CreateAccessKey-user.name
  policy_arn = aws_iam_policy.privesc4-CreateAccessKey.arn
}

# sre.tf from IAM Vulnerable (the target of the credential-takeover paths).
# Changes: no access key; duplicate managed_policy_arns argument dropped (the explicit
# attachment below is kept).
resource "aws_iam_policy" "privesc-sre-admin-policy" {
  name        = "privesc-sre-admin-policy"
  path        = "/"
  description = "High priv policy Role used by SREs"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Action = ["iam:*", "ec2:*", "s3:*"], Effect = "Allow", Resource = "*" }]
  })
}

resource "aws_iam_role" "privesc-sre-role" {
  name = "privesc-sre-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Sid       = ""
      Principal = { AWS = aws_iam_user.privesc-sre-user.arn }
    }]
  })
}

resource "aws_iam_user" "privesc-sre-user" {
  name = "privesc-sre-user"
  path = "/"
}

resource "aws_iam_group" "privesc-sre-group" {
  name = "privesc-sre-group"
  path = "/"
}

resource "aws_iam_group_membership" "privesc-sre-group-membership" {
  name  = "privesc-sre-group-membership"
  users = [aws_iam_user.privesc-sre-user.name]
  group = aws_iam_group.privesc-sre-group.name
}

resource "aws_iam_group_policy_attachment" "privesc-sre-group-attach-policy" {
  group      = aws_iam_group.privesc-sre-group.name
  policy_arn = aws_iam_policy.privesc-sre-admin-policy.arn
}

resource "aws_iam_role_policy_attachment" "privesc-sre-role-attach-policy" {
  role       = aws_iam_role.privesc-sre-role.name
  policy_arn = aws_iam_policy.privesc-sre-admin-policy.arn
}
