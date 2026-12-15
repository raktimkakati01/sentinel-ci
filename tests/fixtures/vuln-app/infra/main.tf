resource "aws_security_group_rule" "open" {
  cidr_blocks = ["0.0.0.0/0"]
}
resource "aws_s3_bucket" "b" {
  acl = "public-read"
}
