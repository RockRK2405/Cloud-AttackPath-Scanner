# adapted from BishopFox/iam-vulnerable (MIT) modules/free-resources/privesc-paths/privesc3-CreateEC2WithExistingIP.tf + service-linked-role-common.tf

resource "aws_iam_policy" "privesc3-CreateEC2WithExistingInstanceProfile" {
  name        = "privesc3-CreateEC2WithExistingInstanceProfile"
  path        = "/"
  description = "Allows privesc via ec2:RunInstances and iam:passrole and includes some other helpful permissions"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Action = ["iam:PassRole", "ec2:DescribeInstances", "ec2:RunInstances", "ec2:CreateKeyPair", "ec2:AssociateIamInstanceProfile"], Effect = "Allow", Resource = "*" }]
  })
}

resource "aws_iam_user" "privesc3-CreateEC2WithExistingInstanceProfile-user" {
  name = "privesc3-CreateEC2WithExistingInstanceProfile-user"
  path = "/"
}

resource "aws_iam_user_policy_attachment" "privesc3-CreateEC2WithExistingInstanceProfile-user-attach-policy" {
  user       = aws_iam_user.privesc3-CreateEC2WithExistingInstanceProfile-user.name
  policy_arn = aws_iam_policy.privesc3-CreateEC2WithExistingInstanceProfile.arn
}

# Shared by IAM Vulnerable's PassRole paths (service-linked-role-common.tf), trimmed to the
# services in our scope. AmazonSSMManagedInstanceCore attachment dropped (no SSM in v1 scope).
resource "aws_iam_policy" "privesc-high-priv-service-policy" {
  name        = "privesc-high-priv-service-policy"
  path        = "/"
  description = "High priv policy"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Action = "*", Effect = "Allow", Resource = "*" }]
  })
}

resource "aws_iam_role" "privesc-high-priv-service-role" {
  name = "privesc-high-priv-service-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Sid       = ""
      Principal = { Service = ["ec2.amazonaws.com", "lambda.amazonaws.com", "cloudformation.amazonaws.com", "glue.amazonaws.com"] }
    }]
  })
}

resource "aws_iam_instance_profile" "privesc-high-priv-service-policy_profile" {
  name = "privesc-high-priv-service-profile"
  role = aws_iam_role.privesc-high-priv-service-role.name
}

resource "aws_iam_role_policy_attachment" "privesc-high-priv-service-role-attach-policy1" {
  role       = aws_iam_role.privesc-high-priv-service-role.name
  policy_arn = aws_iam_policy.privesc-high-priv-service-policy.arn
}
