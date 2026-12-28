# adapted from RhinoSecurityLabs/cloudgoat (BSD-3-Clause) scenarios/aws/cloud_breach_s3
# Safety changes: no nginx reverse proxy (user_data and provisioner removed), no key pair, no
# cardholder CSV files, placeholder AMI. Nothing listens on the instance.

locals {
  cgid             = "h11"
  s3_bucket_suffix = "h11"
  # CloudGoat fills this with the player's own IP; a documentation address stands in for it.
  cg_whitelist = ["198.51.100.7/32"]
}

resource "aws_vpc" "cg-vpc" {
  cidr_block           = "10.10.0.0/16"
  enable_dns_hostnames = true
  tags                 = { Name = "CloudGoat ${local.cgid} VPC" }
}

resource "aws_internet_gateway" "cg-internet-gateway" {
  vpc_id = aws_vpc.cg-vpc.id
  tags   = { Name = "CloudGoat ${local.cgid} Internet Gateway" }
}

resource "aws_subnet" "cg-public-subnet-1" {
  cidr_block = "10.10.10.0/24"
  vpc_id     = aws_vpc.cg-vpc.id
  tags       = { Name = "CloudGoat ${local.cgid} Public Subnet #1" }
}

resource "aws_route_table" "cg-public-subnet-route-table" {
  vpc_id = aws_vpc.cg-vpc.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.cg-internet-gateway.id
  }
  tags = { Name = "CloudGoat ${local.cgid} Route Table for Public Subnet" }
}

resource "aws_route_table_association" "cg-public-subnet-1-route-association" {
  subnet_id      = aws_subnet.cg-public-subnet-1.id
  route_table_id = aws_route_table.cg-public-subnet-route-table.id
}

resource "aws_iam_role" "cg-banking-WAF-Role" {
  name = "cg-banking-WAF-Role-${local.cgid}"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Action = "sts:AssumeRole", Principal = { Service = "ec2.amazonaws.com" }, Effect = "Allow", Sid = "" }]
  })
  tags = { Name = "cg-banking-WAF-Role-${local.cgid}" }
}

resource "aws_iam_role_policy_attachment" "cg-banking-WAF-Role-s3" {
  role       = aws_iam_role.cg-banking-WAF-Role.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonS3FullAccess"
}

resource "aws_iam_instance_profile" "cg-ec2-instance-profile" {
  name = "cg-ec2-instance-profile-${local.cgid}"
  role = aws_iam_role.cg-banking-WAF-Role.name
}

resource "aws_security_group" "cg-ec2-ssh-security-group" {
  name        = "cg-ec2-ssh-${local.cgid}"
  description = "CloudGoat ${local.cgid} Security Group for EC2 Instance over SSH"
  vpc_id      = aws_vpc.cg-vpc.id
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = local.cg_whitelist
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
  tags = { Name = "cg-ec2-ssh-${local.cgid}" }
}

resource "aws_security_group" "cg-ec2-http-security-group" {
  name        = "cg-ec2-http-${local.cgid}"
  description = "CloudGoat ${local.cgid} Security Group for EC2 Instance over HTTP"
  vpc_id      = aws_vpc.cg-vpc.id
  ingress {
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = local.cg_whitelist
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
  tags = { Name = "cg-ec2-http-${local.cgid}" }
}

resource "aws_instance" "ec2-vulnerable-proxy-server" {
  ami                         = "ami-12c6146b"
  instance_type               = "t3.nano"
  iam_instance_profile        = aws_iam_instance_profile.cg-ec2-instance-profile.name
  subnet_id                   = aws_subnet.cg-public-subnet-1.id
  associate_public_ip_address = true
  vpc_security_group_ids = [
    aws_security_group.cg-ec2-ssh-security-group.id,
    aws_security_group.cg-ec2-http-security-group.id,
  ]
  tags = { Name = "ec2-vulnerable-proxy-server-${local.cgid}" }
}

resource "aws_s3_bucket" "cg-cardholder-data-bucket" {
  bucket        = "cg-cardholder-data-bucket-${local.s3_bucket_suffix}"
  force_destroy = true
  # Adaptation: our sensitivity model is tag-based; the scenario says this bucket holds
  # cardholder data, which is restricted.
  tags = { Name = "cg-cardholder-data-bucket-${local.s3_bucket_suffix}", DataClassification = "restricted" }
}
