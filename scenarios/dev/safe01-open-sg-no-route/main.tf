# Look-alike: open SG + public IP, but the subnet's route table has no route to the IGW.
# (The IGW exists in the VPC; the subnet uses an explicit local-only route table.)

resource "aws_vpc" "main" {
  cidr_block = "10.11.0.0/16"
  tags       = { Name = "safe01-vpc" }
}

resource "aws_internet_gateway" "igw" {
  vpc_id = aws_vpc.main.id
  tags   = { Name = "safe01-igw" }
}

resource "aws_subnet" "app" {
  vpc_id     = aws_vpc.main.id
  cidr_block = "10.11.1.0/24"
  tags       = { Name = "safe01-app" }
}

resource "aws_security_group" "app" {
  name   = "safe01-sg"
  vpc_id = aws_vpc.main.id
}

resource "aws_vpc_security_group_ingress_rule" "ssh_from_anywhere" {
  security_group_id = aws_security_group.app.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
}

resource "aws_iam_role" "app" {
  name = "safe01-app-role"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ec2.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "app" {
  name = "read-data"
  role = aws_iam_role.app.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::pb-safe01-data/*" }]
  })
}

resource "aws_iam_instance_profile" "app" {
  name = "safe01-app-profile"
  role = aws_iam_role.app.name
}

resource "aws_instance" "app" {
  ami                         = "ami-12c6146b"
  instance_type               = "t3.nano"
  subnet_id                   = aws_subnet.app.id
  vpc_security_group_ids      = [aws_security_group.app.id]
  associate_public_ip_address = true
  iam_instance_profile        = aws_iam_instance_profile.app.name
  tags                        = { Name = "safe01-app" }
}

resource "aws_s3_bucket" "data" {
  bucket = "pb-safe01-data"
  tags   = { DataClassification = "restricted" }
}

resource "aws_route_table" "private" {
  vpc_id = aws_vpc.main.id
  tags   = { Name = "safe01-private-rt" }
}

resource "aws_route_table_association" "app" {
  subnet_id      = aws_subnet.app.id
  route_table_id = aws_route_table.private.id
}
