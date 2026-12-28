# adapted from BishopFox/iam-vulnerable (MIT) modules/free-resources/privesc-paths/privesc7-AttachUserPolicy.tf

resource "aws_iam_policy" "privesc7-AttachUserPolicy" {
  name        = "privesc7-AttachUserPolicy"
  path        = "/"
  description = "Allows privesc via iam:AttachUserPolicy"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Action = "iam:AttachUserPolicy", Effect = "Allow", Resource = "*" }]
  })
}

resource "aws_iam_user" "privesc7-AttachUserPolicy-user" {
  name = "privesc7-AttachUserPolicy-user"
  path = "/"
}

resource "aws_iam_user_policy_attachment" "privesc7-AttachUserPolicy-user-attach-policy" {
  user       = aws_iam_user.privesc7-AttachUserPolicy-user.name
  policy_arn = aws_iam_policy.privesc7-AttachUserPolicy.arn
}
