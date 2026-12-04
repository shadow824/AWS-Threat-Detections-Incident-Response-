# Shared network foundation required by Member 2's first five deliverables.
# The VPC is owned by the root stack; its ID is passed into the Member 2 child module.
resource "aws_vpc" "network" {
  cidr_block           = var.network_vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags = {
    Name      = "${var.project_name}-network-vpc"
    Component = "NetworkFoundation"
    Member    = "shared-network-foundation"
    Owner     = "Project"
  }
}

resource "aws_internet_gateway" "network" {
  vpc_id = aws_vpc.network.id
  tags = {
    Name      = "${var.project_name}-network-igw"
    Component = "NetworkFoundation"
    Member    = "shared-network-foundation"
  }
}

resource "aws_subnet" "public_a" {
  vpc_id                  = aws_vpc.network.id
  cidr_block              = var.public_subnet_a_cidr
  availability_zone       = var.public_subnet_a_az
  map_public_ip_on_launch = false
  tags = {
    Name      = "${var.project_name}-public-a"
    Component = "NetworkFoundation"
    Member    = "shared-network-foundation"
  }
}

resource "aws_subnet" "public_b" {
  vpc_id                  = aws_vpc.network.id
  cidr_block              = var.public_subnet_b_cidr
  availability_zone       = var.public_subnet_b_az
  map_public_ip_on_launch = false
  tags = {
    Name      = "${var.project_name}-public-b"
    Component = "NetworkFoundation"
    Member    = "shared-network-foundation"
  }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.network.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.network.id
  }
  tags = {
    Name      = "${var.project_name}-public-rt"
    Component = "NetworkFoundation"
    Member    = "shared-network-foundation"
  }
}

resource "aws_route_table_association" "public_a" {
  subnet_id      = aws_subnet.public_a.id
  route_table_id = aws_route_table.public.id
}

resource "aws_route_table_association" "public_b" {
  subnet_id      = aws_subnet.public_b.id
  route_table_id = aws_route_table.public.id
}

resource "aws_security_group" "network_alb" {
  name        = "${var.project_name}-network-alb-sg"
  description = "Allow HTTP access to the demonstration ALB; tune ingress CIDR for the project."
  vpc_id      = aws_vpc.network.id

  ingress {
    description = "HTTP listener"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = [var.alb_ingress_cidr_ipv4]
  }

  egress {
    description = "Allow outbound responses and health-independent ALB traffic"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name      = "${var.project_name}-network-alb-sg"
    Component = "NetworkFoundation"
    Member    = "shared-network-foundation"
  }
}

# An ALB is required for the ELB Access Logs task. A fixed 404 listener provides
# a real listener without inventing an application, EC2 instance, or target group.
resource "aws_lb" "network" {
  name               = "${var.project_name}-network-alb"
  internal           = false
  load_balancer_type = "application"
  security_groups    = [aws_security_group.network_alb.id]
  subnets            = [aws_subnet.public_a.id, aws_subnet.public_b.id]
  enable_deletion_protection = false

  access_logs {
    bucket  = module.member2_network_monitoring.alb_logs_bucket_name
    prefix  = module.member2_network_monitoring.alb_logs_prefix
    enabled = true
  }

  depends_on = [module.member2_network_monitoring]

  tags = {
    Name      = "${var.project_name}-network-alb"
    Component = "NetworkMonitoring"
    Member    = "member-2-network-security"
    Owner     = "Member2"
  }
}

resource "aws_lb_listener" "network_http" {
  load_balancer_arn = aws_lb.network.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type = "fixed-response"
    fixed_response {
      content_type = "text/plain"
      message_body = "Network monitoring ALB is active; no application target is configured."
      status_code  = "404"
    }
  }
}
