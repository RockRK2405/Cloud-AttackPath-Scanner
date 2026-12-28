# adapted from BishopFox/iam-vulnerable (MIT) modules/free-resources/privesc-paths/privesc2-SetExistingDefaultPolicyVersion.tf

resource "aws_iam_policy" "privesc2-SetExistingDefaultPolicyVersion" {
  name        = "privesc2-SetExistingDefaultPolicyVersion"
  path        = "/"
  description = "Allows privesc via iam:SetDefaultPolicyVersion"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Action = "iam:SetDefaultPolicyVersion", Effect = "Allow", Resource = "*" }]
  })
}

resource "aws_iam_user" "privesc2-SetExistingDefaultPolicyVersion-user" {
  name = "privesc2-SetExistingDefaultPolicyVersion-user"
  path = "/"
}

resource "aws_iam_user_policy_attachment" "privesc2-SetExistingDefaultPolicyVersion-user-attach-policy" {
  user       = aws_iam_user.privesc2-SetExistingDefaultPolicyVersion-user.name
  policy_arn = aws_iam_policy.privesc2-SetExistingDefaultPolicyVersion.arn
}
