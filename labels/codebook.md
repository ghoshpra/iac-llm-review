# Labeling codebook

Don't change these rules mid-pass. If a rule must change, note the row_id where it changed and re-check earlier rows.

## Unit of labeling

- One row = one (resource, issue). A resource with two different issues gets two rows (duplicate the row, keep `row_id` blank or suffixed).
- `none` = you checked the resource against all 7 categories and found nothing.
- Label what the code says as written. Don't assume a provider default, a variable's value, or another module will fix it, except where a rule below says so.
- `cwe` is optional; fill `severity` where a rule below sets it, and fill `notes` whenever you hesitate.

## Categories

### open_network
Network exposure from public sources (`0.0.0.0/0` or `::/0`).

Counts:
- any port open to `0.0.0.0/0` or `::/0`, except 80/443 on a public load balancer
- SSH (22), RDP (3389) or a database port (3306, 5432, 1433, 1521, 27017, 6379, ...) open to anything public, always, whatever the resource
- public IPs on instances that don't need them

Anchor:
```hcl
resource "aws_security_group" "web" {
  ingress { from_port = 22  to_port = 22  protocol = "tcp"  cidr_blocks = ["0.0.0.0/0"] }
}
```
Does not count: ports 80/443 open on a public load balancer (that exposure is intended), or `0.0.0.0/0` **egress** only. An HTTP listener on 80 with no redirect to HTTPS is `unencrypted`, not `open_network`.

### unencrypted
Data at rest or in transit without encryption, weak or missing TLS, missing customer-managed key.

Anchor:
```hcl
resource "aws_ebs_volume" "data" {
  availability_zone = "us-west-2a"
  size              = 40
  encrypted         = false
}
```
Severity:
- no encryption at all: `high`
- encrypted, but with a provider-managed key instead of a customer-managed key (CMK): still `unencrypted`, severity `low`
- HTTP listener on port 80 with no redirect to HTTPS (plaintext in transit): `unencrypted`

Does not count: a resource that has no encryption setting at all (e.g. a security group).

### public_storage
Storage, snapshots, images or databases readable or writable by the public or anonymous users.

Anchor:
```hcl
resource "aws_s3_bucket_acl" "logs" {
  bucket = aws_s3_bucket.logs.id
  acl    = "public-read"
}
```
Does not count: a database with a public IP but auth required. That is `open_network`, not `public_storage`.

### broad_iam
Wildcard actions or resources, admin or owner roles, over-privileged identities or service accounts.

Anchor:
```hcl
resource "aws_iam_policy" "app" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
}
```
Does not count: a wildcard limited to read-only actions on one named resource, e.g. `s3:Get*` on one bucket ARN.

### missing_logging
Logging, monitoring, audit trails or flow logs disabled **or not configured**, but only for resources on the logging-control list below. In Terraform, leaving logging out leaves it off.

Anchor:
```hcl
resource "aws_cloudtrail" "main" { enable_logging = false }
resource "aws_s3_bucket" "data" { bucket = "data" }   # no access logging configured anywhere in the unit
```
Does not count: a resource that is not on the logging-control list, even if it has some optional log setting.

### hardcoded_secret
Passwords, keys, tokens or other secrets written in the code.

Anchor:
```hcl
resource "aws_db_instance" "db" {
  username = "admin"
  password = "Aa1234321Bb"
}
```
Does not count: `password = var.db_password` with no default, or a value read from a secrets manager. A variable **with** a literal default in the same unit does count; label the resource that uses it.

### other
Security-relevant issues that fit none of the six above. Add to the list as you go, and keep the two columns consistent.

| Counts as `other` | Excluded (not security) |
|---|---|
| IMDSv1 allowed (no `http_tokens = "required"`) | Deletion protection off |
| KMS key rotation disabled | Backups or retention not set |
| Privileged containers, or running as root | S3 versioning off |
| No WAF on a public endpoint | Missing tags |
| MFA not enforced (MFA delete, IAM) | Instance sizes, cost settings |
| Auto patching or upgrades disabled | Availability zones, redundancy |

`other` is a mixed bag, so it is reported separately in the results and its recall isn't read as meaningful.

## Tie-breakers

- One issue, two possible categories: use the more specific one (`public_storage` over `open_network` for a public bucket; `hardcoded_secret` over `broad_iam` for a key in an IAM resource).
- Issue spread over two resources (e.g. bucket + separate ACL resource): label the resource whose attribute causes it.
- **Logging-control list** (the only resources that get `missing_logging` when logging is not configured): S3 access logs, CloudTrail, VPC flow logs, load balancer access logs, database audit logs, API Gateway, CloudFront, Key Vault diagnostics.
- Ports 80/443 on a public load balancer: not `open_network`. Port 80 without an HTTPS redirect: `unencrypted`.
- KICS `suggested_category` is a hint from the query name. Override it whenever the code says otherwise, and say why in `notes`.
