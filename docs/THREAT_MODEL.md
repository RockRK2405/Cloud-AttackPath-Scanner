# Threat model

Two separate questions:

1. **What does PathBreaker detect?** (the attacker model used for paths)
2. **How could PathBreaker itself cause harm?** (the security of our own tool)

## 1. Attacker model used for analysis

| Attacker | Starting point | Modelled as |
|---|---|---|
| Anonymous internet attacker | any public IP | `internet` node |
| Holder of stolen IAM user credentials | one IAM user's access keys | each non-admin IAM user is an entry node |

Out of scope for v1: malicious insiders with console access, compromised CI systems, supply-chain
attacks, attacks across accounts or organisations, and exploitation of software vulnerabilities.
We assume that an attacker who can reach an instance's open port **may** be able to run code
there. This is the usual "assume breach" assumption: PathBreaker does not check whether anything
is actually listening or vulnerable, and says so in the evidence.

## 2. Assets and risks of the tool itself

| Asset | Risk | Control |
|---|---|---|
| AWS account | the scanner changes or damages resources | scanner role is `SecurityAudit` plus an explicit deny of every non-read action (`lab/bootstrap/main.tf`); `ReadOnlyClient` raises on any call that is not `describe_`/`get_`/`list_`; an AST test checks every client call in the collectors |
| AWS account | wrong account scanned or deployed to | `AccountGuard` calls `sts:GetCallerIdentity` before every client is created and aborts unless the account id is in `PATHBREAKER_ALLOWED_ACCOUNTS` |
| AWS credentials | long-lived keys leak | no access keys anywhere: AWS SSO / `aws sts assume-role` locally, GitHub OIDC in CI; separate scanner and lab-deployer roles |
| CI secrets | forked PR steals credentials | the PR check needs **no** credentials (plan with placeholder credentials and skipped AWS calls); it runs on `pull_request` (read-only token, no secrets); the comment is posted by a separate `workflow_run` job that never checks out PR code |
| CI runner | PR runs code during `terraform plan` (`external` data source, malicious provider) | runs in the unprivileged `pull_request` job with no secrets; Terraform may install only `hashicorp/aws` from a SHA256-verified local mirror (`direct { exclude = ["*/*/*"] }`), tested by `tests/test_tfrun_safety.py`; residual risk: a bug in the AWS provider itself |
| PR comments | a PR edits `pr-check.yml` (it runs from the PR) and uploads a forged artifact to comment on another PR | `pr-comment.yml` runs base-branch code only, accepts the PR number only if that PR's head SHA equals the triggering run's head SHA, requires the marker and caps the length; the comment text of a forged artifact is attacker-chosen but lands only on the attacker's own PR |
| Report readers | stored XSS through resource names or tags | all data goes into the page as JSON in a `<script type="application/json">` block with `<`, `>` and `&` escaped, and is inserted with `textContent` only; tests use hostile names |
| Repository | committed state, plans, real account ids, credentials | `.gitignore`; `scripts/check_repo_hygiene.py` (run in CI) fails if a 12-digit account id other than the synthetic ones, a tfstate file or an access-key pattern is committed |
| Lab account | lab becomes really exploitable | lab data is fake; no vulnerable apps; nothing listens on open ports; no role trusts `*`; scenarios that model `Principal: "*"` are only planned or deployed into the local simulator, never into AWS |
| Money | lab costs grow | budget alert before first deploy, smallest resources, one region, no NAT/LB/RDS, `make lab-destroy` + `make lab-verify-empty` |
| Users | false sense of safety | missing permissions → "not assessed", never "safe"; unknown values → `possible` edge; limitations listed in the report |
| Developer machine | simulator code reaches real AWS | simulator endpoints must be loopback; sim runs strip `AWS_*` credentials and profiles from Terraform's environment and use placeholder keys; `sim_destroy` refuses a work dir without a loopback endpoints block |
| Fix PRs | a fix breaks production or opens a new path | fixes are re-planned and the graph is rebuilt; the PR is only proposed if the target path is gone and no new path appeared; never auto-merged or applied |

## Decisions that are not left to an LLM

Whether a path exists, how it is scored, and whether a fix is safe are decided by deterministic
code and Terraform's own plan. No LLM is called at runtime.
