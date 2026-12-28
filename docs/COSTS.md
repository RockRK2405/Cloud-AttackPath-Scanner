# Costs

## Current mode: simulated cloud (cost: $0)

The project currently runs entirely without AWS: Terraform plans use placeholder credentials and
skip all AWS calls, and the "live" scan runs against moto, which emulates AWS locally. No AWS
account, card or free tier is needed. Everything below applies only if you later choose to deploy
the real lab.

## If you deploy the real lab later

Prices are **us-east-1 on-demand list prices as remembered at the time of writing; they could not
be checked from this environment** (the AWS pricing site is not reachable). Check
<https://aws.amazon.com/pricing/> or run `infracost` on the plan before you approve a deployment.

What `lab/env/` actually creates (`lab/deploy.sh plan` prints this estimate before asking):

| Resource | Lab size | Approximate cost |
|---|---|---|
| EC2 `t4g.nano` (IMDSv2, nothing listening) | 1, a few hours | ~$0.0042/hour |
| Public IPv4 address | 1 | ~$0.005/hour (AWS charges for every public IPv4) |
| EBS gp3 root volume, 8 GiB | 1 | ~$0.08/GiB-month → cents for a few hours |
| S3 bucket with one fake CSV | 1 | < $0.01 |
| IAM users, roles, policies, VPC, subnet, IGW, route table, SG | | $0 |
| AWS Budgets alert (`lab/bootstrap/`) | 1 | free for the first two budgets |

No Secrets Manager secret and no Lambda are deployed in the real lab (they are covered by the
simulator scenarios instead), so there is no per-secret charge.

**Expected: about $0.02 for a 2-hour session**, provided the lab is destroyed afterwards.
A forgotten lab costs roughly $7 a month (EC2 + public IPv4 + EBS); the budget alert emails at 50%
of $5.

Not used without your explicit approval: NAT gateways (~$0.045/hour + data), load balancers,
RDS / managed databases, KMS customer keys, VPC endpoints.

## Guard rails

1. `lab/bootstrap/` creates an AWS Budgets alert (default $5; emails at 50% of actual and 100% of
   forecast spend) **before** the lab can be deployed. `make lab-deploy` refuses to run
   if the bootstrap has not been applied.
2. Every resource is tagged `Project=pathbreaker`, `Owner`, `Environment=lab`, `TTL`.
3. Only one region (`us-east-1` by default, variable `region`).
4. `terraform apply` / `destroy` are never run without showing you the plan and cost estimate and
   getting your typed `yes`.
5. One command destroys the lab: `make lab-destroy`. One command confirms nothing is left:
   `make lab-verify-empty` (lists every resource with the `Project=pathbreaker` tag through the
   Resource Groups Tagging API, plus untaggable IAM entities by name prefix).
