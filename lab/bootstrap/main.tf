# One-time account setup for the REAL lab. Never applied by automation (see lab/README.md).
# Creates: a monthly budget alert, a read-only scanner role (GitHub OIDC, 1h sessions) and a
# deployer role (humans, MFA, one region, IAM limited to the /pathbreaker-lab/ path).

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = "= 6.75.0" }
  }
}

variable "region" {
  type    = string
  default = "us-east-1"
}
variable "alert_email" {
  type        = string
  description = "Where budget alerts go"
}
variable "monthly_budget_usd" {
  type    = string
  default = "5"
}
variable "github_repo" {
  type        = string
  description = "owner/repo allowed to assume the scanner role via OIDC"
}

provider "aws" {
  region = var.region
  default_tags {
    tags = { Project = "pathbreaker", Environment = "lab", ManagedBy = "terraform" }
  }
}

data "aws_caller_identity" "me" {}

resource "aws_budgets_budget" "lab" {
  name         = "pathbreaker-lab"
  budget_type  = "COST"
  limit_amount = var.monthly_budget_usd
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 50
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [var.alert_email]
  }
  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = [var.alert_email]
  }
}

# ---- scanner: GitHub Actions via OIDC, read-only, 1 hour --------------------------------------
resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

resource "aws_iam_role" "scanner" {
  name                 = "pathbreaker-scanner"
  path                 = "/pathbreaker/"
  max_session_duration = 3600
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = aws_iam_openid_connect_provider.github.arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:sub" = "repo:${var.github_repo}:ref:refs/heads/main"
        }
      }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "scanner_audit" {
  role       = aws_iam_role.scanner.name
  policy_arn = "arn:aws:iam::aws:policy/SecurityAudit"
}

# SecurityAudit is read-only metadata access. Make the "never write, never read data" intent explicit.
resource "aws_iam_role_policy" "scanner_guardrail" {
  name = "deny-writes-and-data"
  role = aws_iam_role.scanner.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Deny"
      NotAction = [
        "iam:Get*", "iam:List*", "ec2:Describe*", "s3:GetBucket*", "s3:ListAllMyBuckets", "s3:GetAccountPublicAccessBlock",
        "lambda:Get*", "lambda:List*", "secretsmanager:DescribeSecret", "secretsmanager:GetResourcePolicy",
        "secretsmanager:ListSecrets", "sts:GetCallerIdentity", "iam:SimulatePrincipalPolicy"
      ]
      Resource = "*"
    }]
  })
}

# ---- deployer: humans with MFA, one region, IAM only under /pathbreaker-lab/ ---------------------
resource "aws_iam_role" "deployer" {
  name                 = "pathbreaker-lab-deployer"
  path                 = "/pathbreaker/"
  max_session_duration = 3600
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.me.account_id}:root" }
      Action    = "sts:AssumeRole"
      Condition = { Bool = { "aws:MultiFactorAuthPresent" = "true" } }
    }]
  })
}

resource "aws_iam_role_policy" "deployer" {
  name = "lab-deploy"
  role = aws_iam_role.deployer.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "LabServicesOneRegion"
        Effect    = "Allow"
        Action    = ["ec2:*", "s3:*", "lambda:*", "ssm:GetParameter*", "tag:GetResources"]
        Resource  = "*"
        Condition = { StringEquals = { "aws:RequestedRegion" = var.region } }
      },
      {
        Sid    = "LabIamOnly"
        Effect = "Allow"
        Action = ["iam:*Role*", "iam:*Policy*", "iam:*InstanceProfile*", "iam:*User*", "iam:*Group*", "iam:Tag*",
        "iam:Untag*", "iam:List*", "iam:Get*"]
        Resource = [
          "arn:aws:iam::${data.aws_caller_identity.me.account_id}:role/pathbreaker-lab/*",
          "arn:aws:iam::${data.aws_caller_identity.me.account_id}:policy/pathbreaker-lab/*",
          "arn:aws:iam::${data.aws_caller_identity.me.account_id}:instance-profile/pathbreaker-lab/*",
          "arn:aws:iam::${data.aws_caller_identity.me.account_id}:user/pathbreaker-lab/*",
          "arn:aws:iam::${data.aws_caller_identity.me.account_id}:group/pathbreaker-lab/*",
        ]
      },
      {
        Sid      = "NoExpensiveServices"
        Effect   = "Deny"
        Action   = ["ec2:CreateNatGateway", "elasticloadbalancing:*", "rds:*"]
        Resource = "*"
      },
      {
        Sid       = "OnlyTinyInstances"
        Effect    = "Deny"
        Action    = "ec2:RunInstances"
        Resource  = "arn:aws:ec2:*:*:instance/*"
        Condition = { StringNotLike = { "ec2:InstanceType" = ["t4g.nano", "t4g.micro"] } }
      },
      {
        Sid      = "NoKeysForUsers"
        Effect   = "Deny"
        Action   = ["iam:CreateAccessKey", "iam:CreateLoginProfile"]
        Resource = "*"
      }
    ]
  })
}

output "scanner_role_arn" { value = aws_iam_role.scanner.arn }
output "deployer_role_arn" { value = aws_iam_role.deployer.arn }
