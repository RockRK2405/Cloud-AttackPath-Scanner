# adapted from BishopFox/iam-vulnerable (MIT) modules/free-resources/privesc-paths/privesc1-CreateNewPolicyVersion.tf

resource "aws_iam_policy" "privesc1-CreateNewPolicyVersion" {
  name        = "privesc1-CreateNewPolicyVersion"
  path        = "/"
  description = "Allows privesc via iam:CreatePolicyVersion"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Action = "iam:CreatePolicyVersion", Effect = "Allow", Resource = "*" }]
  })
}

resource "aws_iam_user" "privesc1-CreateNewPolicyVersion-user" {
  name = "privesc1-CreateNewPolicyVersion-user"
  path = "/"
}

resource "aws_iam_user_policy_attachment" "privesc1-CreateNewPolicyVersion-user-attach-policy" {
  user       = aws_iam_user.privesc1-CreateNewPolicyVersion-user.name
  policy_arn = aws_iam_policy.privesc1-CreateNewPolicyVersion.arn
}
