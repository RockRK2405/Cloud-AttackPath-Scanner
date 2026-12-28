# Path type 3: role-assumption chain -> admin.

resource "aws_iam_user" "analyst" {
  name = "dev03-analyst"
}

resource "aws_iam_user_policy" "analyst" {
  name = "assume-support"
  user = aws_iam_user.analyst.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Resource = "arn:aws:iam::${local.account_id}:role/dev03-support" }]
  })
}

resource "aws_iam_role" "support" {
  name = "dev03-support"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { AWS = "arn:aws:iam::${local.account_id}:user/dev03-analyst" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "support" {
  name = "assume-ops"
  role = aws_iam_role.support.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Resource = "arn:aws:iam::${local.account_id}:role/dev03-ops" }]
  })
}

resource "aws_iam_role" "ops" {
  name = "dev03-ops"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { AWS = "arn:aws:iam::${local.account_id}:role/dev03-support" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "ops" {
  name = "assume-breakglass"
  role = aws_iam_role.ops.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Resource = "arn:aws:iam::${local.account_id}:role/dev03-breakglass" }]
  })
}

resource "aws_iam_role" "breakglass" {
  name = "dev03-breakglass"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { AWS = "arn:aws:iam::${local.account_id}:role/dev03-ops" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "breakglass" {
  name = "everything"
  role = aws_iam_role.breakglass.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}
