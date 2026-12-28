# Real-AWS lab (optional, never deployed by this repository)

Everything in this project works without AWS: `make sim` deploys the scenarios into a local moto
simulator instead. This folder is only for a later run against your own **dedicated** test account.
None of it has been applied; both configurations pass `terraform fmt -check` and `validate`.

## What it contains

| Folder | Creates | Why |
|---|---|---|
| `bootstrap/` | $5 AWS Budgets alert; GitHub OIDC provider; `pathbreaker-scanner` role (OIDC, `SecurityAudit` + deny-all-writes guardrail, 1 h sessions); `pathbreaker-lab-deployer` role (MFA required; only the services and sizes the lab needs; no NAT/ELB/RDS; no access keys) | budget first; separate scanning and deploying roles; short-lived credentials only |
| `env/` | VPC, one public `t4g.nano` with IMDSv2 and **no software listening**, an SG open on 443, an instance role that can read an S3 bucket with one fake CSV; a user with `iam:PassRole` + an admin role; a three-role assume chain. All IAM under `/pathbreaker-lab/`, everything tagged `Project=pathbreaker` | gives the scanner one real example of three path types |

What is deliberately absent: vulnerable applications, remote shells, listeners, roles trusting `*`
or another account, access keys, NAT gateways, load balancers, databases, real data.

## Order (a human runs these, at a terminal)

1. Sign in to the test account with short-lived credentials (SSO or an assumed role), never root.
2. `cd lab/bootstrap && terraform init && terraform plan -var alert_email=... -var github_repo=owner/repo`
   and apply it **after reading the plan**. This creates the budget and roles.
3. Assume `pathbreaker-lab-deployer` (MFA), then:

```bash
export PATHBREAKER_ALLOWED_ACCOUNTS=<your test account id>
export LAB_SUFFIX=$(openssl rand -hex 3)
make lab-plan          # plan + cost estimate, changes nothing
make lab-deploy        # plan + cost estimate, checks the budget exists, asks you to type "yes"
```

4. Scan with the scanner role (read-only): `pathbreaker scan --out lab-scan`.
5. Clean up and confirm:

```bash
make lab-destroy       # shows the destroy plan, asks you to type "yes"
make lab-verify-empty  # read-only: anything tagged Project=pathbreaker or under /pathbreaker-lab/
```

## Safety checks in `deploy.sh`

* refuses if `PATHBREAKER_ALLOWED_ACCOUNTS` is empty or does not contain the caller's account;
* refuses the root user and warns about long-lived IAM user credentials;
* `apply` refuses unless the `pathbreaker-lab` budget exists;
* `apply`/`destroy` refuse when stdin is not a terminal and need the literal word `yes`;
* `verify-empty` only calls `get-resources` and `list-*`.

Costs: see `docs/COSTS.md` (about $0.02 for a two-hour session).
