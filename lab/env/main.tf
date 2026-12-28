# The REAL lab: the smallest deployment that still shows three path types.
# Never applied by automation; use `make lab-deploy` (shows plan + cost, asks for "yes").
#
#   1. internet -> EC2 (open SG on 443, NOTHING listens: no user_data, minimal AMI) -> role -> S3 (fake data)
#   2. user -> iam:PassRole + ec2:RunInstances -> admin role (no access keys are created)
#   3. user -> assume chain -> admin role
#
# No NAT gateway, load balancer or database. One region. Everything tagged.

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
variable "suffix" {
  type        = string
  description = "Short random suffix so bucket names are unique, e.g. a1b2c3"
}

provider "aws" {
  region = var.region
  default_tags {
    tags = { Project = "pathbreaker", Environment = "lab", ManagedBy = "terraform" }
  }
}

data "aws_caller_identity" "me" {}
data "aws_ssm_parameter" "al2023_minimal" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-minimal-kernel-default-arm64"
}

locals {
  path    = "/pathbreaker-lab/"
  bucket  = "pb-lab-customer-data-${var.suffix}"
  account = data.aws_caller_identity.me.account_id
}

# ---- 1. public instance -> role -> bucket ------------------------------------------------------
resource "aws_vpc" "lab" {
  cidr_block = "10.42.0.0/16"
  tags       = { Name = "pb-lab-vpc" }
}
resource "aws_internet_gateway" "lab" {
  vpc_id = aws_vpc.lab.id
}
resource "aws_subnet" "public" {
  vpc_id     = aws_vpc.lab.id
  cidr_block = "10.42.1.0/24"
  tags       = { Name = "pb-lab-public" }
}
resource "aws_route_table" "public" {
  vpc_id = aws_vpc.lab.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.lab.id
  }
}
resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}
resource "aws_security_group" "web" {
  name   = "pb-lab-web"
  vpc_id = aws_vpc.lab.id
}
resource "aws_vpc_security_group_ingress_rule" "https" {
  security_group_id = aws_security_group.web.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}
resource "aws_iam_role" "web" {
  name = "pb-lab-web"
  path = local.path
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}
resource "aws_iam_role_policy" "web_read" {
  name = "read-customer-data"
  role = aws_iam_role.web.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::${local.bucket}/*" }]
  })
}
resource "aws_iam_instance_profile" "web" {
  name = "pb-lab-web"
  path = local.path
  role = aws_iam_role.web.name
}
resource "aws_instance" "web" {
  ami                         = data.aws_ssm_parameter.al2023_minimal.value
  instance_type               = "t4g.nano"
  subnet_id                   = aws_subnet.public.id
  vpc_security_group_ids      = [aws_security_group.web.id]
  associate_public_ip_address = true
  iam_instance_profile        = aws_iam_instance_profile.web.name
  metadata_options {
    http_tokens = "required"
  }
  tags = { Name = "pb-lab-web" }
}
resource "aws_s3_bucket" "data" {
  bucket        = local.bucket
  force_destroy = true
  tags          = { DataClassification = "restricted" }
}
resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
resource "aws_s3_object" "fake" {
  bucket  = aws_s3_bucket.data.id
  key     = "customers.csv"
  content = "id,name,email\n1,Test Person,test@example.invalid\n"
}

# ---- 2. PassRole to an admin role -------------------------------------------------------------
resource "aws_iam_role" "admin" {
  name = "pb-lab-admin"
  path = local.path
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
  name = "pb-lab-admin"
  path = local.path
  role = aws_iam_role.admin.name
}
resource "aws_iam_user" "ci" {
  name = "pb-lab-ci" # no access keys or console password are ever created
  path = local.path
}
resource "aws_iam_user_policy" "ci" {
  name = "deploy"
  user = aws_iam_user.ci.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["iam:PassRole", "ec2:RunInstances"], Resource = "*" }]
  })
}

# ---- 3. assume-role chain ------------------------------------------------------------------------
resource "aws_iam_user" "analyst" {
  name = "pb-lab-analyst"
  path = local.path
}
resource "aws_iam_user_policy" "analyst" {
  name = "assume-support"
  user = aws_iam_user.analyst.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Resource = aws_iam_role.support.arn }]
  })
}
resource "aws_iam_role" "support" {
  name = "pb-lab-support"
  path = local.path
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { AWS = aws_iam_user.analyst.arn }, Action = "sts:AssumeRole" }]
  })
}
resource "aws_iam_role_policy" "support" {
  name = "assume-breakglass"
  role = aws_iam_role.support.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Resource = aws_iam_role.breakglass.arn }]
  })
}
resource "aws_iam_role" "breakglass" {
  name = "pb-lab-breakglass"
  path = local.path
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { AWS = aws_iam_role.support.arn }, Action = "sts:AssumeRole" }]
  })
}
resource "aws_iam_role_policy_attachment" "breakglass" {
  role       = aws_iam_role.breakglass.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
