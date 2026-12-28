# adapted from BishopFox/iam-vulnerable (MIT) modules/free-resources/privesc-paths/privesc8-AttachGroupPolicy.tf

resource "aws_iam_policy" "privesc8-AttachGroupPolicy" {
  name        = "privesc8-AttachGroupPolicy"
  path        = "/"
  description = "Allows privesc via iam:AttachGroupPolicy"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Action = "iam:AttachGroupPolicy", Effect = "Allow", Resource = "*" }]
  })
}

resource "aws_iam_user" "privesc8-AttachGroupPolicy-user" {
  name = "privesc8-AttachGroupPolicy-user"
  path = "/"
}

resource "aws_iam_user_policy_attachment" "privesc8-AttachGroupPolicy-user-attach-policy" {
  user       = aws_iam_user.privesc8-AttachGroupPolicy-user.name
  policy_arn = aws_iam_policy.privesc8-AttachGroupPolicy.arn
}

resource "aws_iam_group" "privesc8-AttachGroupPolicy-group" {
  name = "privesc8-AttachGroupPolicy-group"
}

resource "aws_iam_group_membership" "privesc8-AttachGroupPolicy-group-membership" {
  name  = "privesc8-AttachGroupPolicy-group-membership"
  users = [aws_iam_user.privesc8-AttachGroupPolicy-user.name]
  group = aws_iam_group.privesc8-AttachGroupPolicy-group.name
}
