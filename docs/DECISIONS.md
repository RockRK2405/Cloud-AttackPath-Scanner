# Decisions

Each entry: what we chose, the main alternative, and why.

### D-001 NetworkX instead of Neo4j
**Chose:** in-memory `networkx.MultiDiGraph`. **Alternative:** Neo4j / Cartography.
**Why:** lab graphs have tens to hundreds of nodes; no database to run, install or secure; easy to
test offline. Revisit if an account has more than ~100k edges.

### D-002 Simulated cloud (moto) instead of a real AWS account
**Chose:** run the live collectors against moto. **Alternative:** a real test account.
**Why:** the owner has no AWS free tier for this project. moto lets the real boto3 collectors,
pagination and the account guard run end to end at no cost. **Trade-off:** moto does not enforce
IAM and implements only part of each API, so the "live" scan proves the collectors and the
normaliser, not that AWS would make the same authorisation decision. The real-AWS lab code is
kept and can be deployed later.

### D-003 Terraform plans with placeholder credentials
**Chose:** `terraform plan -refresh=false` with fake keys and `skip_*` provider flags.
**Alternative:** plan with real read-only credentials.
**Why:** for new resources the AWS provider makes no API calls during plan, so the PR check needs
no secrets at all, which removes the forked-PR credential risk. **Trade-off:** data sources and
existing state are not supported; values like ARNs are unknown and are resolved from references.

### D-004 Provider from releases.hashicorp.com mirror
**Chose:** `scripts/bootstrap_terraform.sh` downloads Terraform and the pinned AWS provider zip
from releases.hashicorp.com into a filesystem mirror. **Alternative:** `terraform init` from the
registry. **Why:** the development sandbox cannot reach registry.terraform.io. CI uses the normal
registry.

### D-005 Tri-state IAM evaluation
**Chose:** each decision is `ALLOW`, `DENY` or `UNKNOWN`. Unresolvable conditions, unknown policy
documents and unresolved policy variables give `UNKNOWN`, which becomes a `possible` edge.
**Alternative:** treat conditions as always true or always false. **Why:** the spec forbids silent
assumptions; tri-state makes the uncertainty visible.

### D-006 Admin defined by probe actions
**Chose:** a principal is *admin-equivalent* if it is allowed (on `*`) all of: `iam:PutRolePolicy`,
`iam:AttachUserPolicy`, `iam:CreateAccessKey`, `iam:PassRole`, `sts:AssumeRole`, `s3:GetObject`,
`secretsmanager:GetSecretValue`, `ec2:RunInstances`, `lambda:UpdateFunctionCode`. **Alternative:**
match the literal `AdministratorAccess` policy. **Why:** catches `*:*`, `iam:*` + friends and
custom admin policies, and stays explainable.

### D-007 Extra structural edge kinds `stores` and `context`
**Chose:** add `stores` (bucket/secret → data) and `context` (instance → SG/subnet, not traversed).
**Alternative:** stick to the six edge kinds only. **Why:** the spec has separate bucket and
sensitive-data nodes, which need a link; SG/subnet nodes are drawn but are not attack steps.

### D-008 Users as entry points, but only escalation paths count
**Chose:** non-admin IAM users are entries (stolen-keys threat); a path from a user must contain a
privilege-gaining edge. **Alternative:** treat every user→data permission as a path. **Why:**
otherwise every intended permission becomes an "attack path" and the results drown in noise.
Direct over-broad access is still reported as a finding.

### D-009 Fix selection: exact when small, greedy otherwise
**Chose:** brute force over `C(n,k) ≤ 200 000` combinations, else greedy max-coverage.
**Alternative:** an ILP solver (PuLP/OR-Tools). **Why:** no extra dependency; lab sizes are always
in the exact range; the greedy fallback has a known `1 − 1/e` bound when single fixes break paths
(see D-021 for multi-fix paths); the output says which was used.

### D-010 Fixes as override files and explicit denies
**Chose:** write `pathbreaker_fix*.tf` and `*_override.tf` files; IAM fixes are explicit-deny inline
policies. **Alternative:** rewrite the user's HCL. **Why:** no HCL writer is needed (python-hcl2
only reads), edits are additive and reviewable, and an explicit deny is easy to verify by
re-planning. **Trade-off:** override files are less familiar; the PR body says the reviewer may
fold the change into the original resource.

### D-011 Commit synthetic plan JSON for scenarios
**Chose:** commit `scenarios/**/plan.json` generated from fake-credential plans.
**Alternative:** generate them in every test run. **Why:** the offline demo and tests then need no
Terraform binary. They contain only the synthetic account id `123456789012` (moto's default) and
fake data; `scripts/check_repo_hygiene.py` enforces that. Real plan files stay ignored.

### D-012 Sensitivity from tags
**Chose:** tag `DataClassification` = `restricted` | `confidential` | `internal` | `public`;
secrets default to `confidential`, buckets to `internal`. **Alternative:** content scanning
(Macie). **Why:** read-only, cheap and explainable; content scanning would read customer data.

### D-013 Python 3.12 via a pinned venv, `uv`
**Chose:** `uv` to create the venv and install exact pins. **Alternative:** Poetry.
**Why:** already available, fast, and the pins live in `pyproject.toml`.

### D-014 Simulated cloud: moto server + real Terraform
**Chose:** run moto 5.2.7 as a local HTTP server, `terraform apply` the scenario into it with the
real AWS provider (endpoints block pointed at `127.0.0.1`), then scan it with the same boto3
collectors used for real AWS. **Alternative:** LocalStack; or only test against plan JSON.
**Why:** no AWS account or free tier needed; exercises the real provider, real state and the real
read-only collectors; moto is a pinned Python dependency (LocalStack needs Docker).
**Limits:** moto does not enforce IAM (so the simulator cannot prove an attacker *could* act),
and some APIs differ (below). `tfrun.require_local_endpoint` refuses any non-loopback endpoint.

### D-015 Simulator workarounds (moto behaviour, not scanner logic)
* Provider 6.x sends bucket tags inside `CreateBucket`, which moto drops. `tfrun._sim_bucket_tags`
  re-applies `tags_all` from state with `PutBucketTagging` (loopback only), then refreshes state.
* s3control calls use an `<account>.` host prefix that does not resolve on `127.0.0.1`.
  `AccountGuard` strips it with a `before-send` hook **only** when an endpoint URL is configured.
* moto records instance security groups on ENIs; the collector reads SGs and public IPs from the
  instance *and* all its ENIs (also correct for real multi-ENI instances).
* AWS rejects a duplicate Lambda permission statement id; moto stores it. Provider 6.x adds
  `FunctionURLAllowPublicAccess` itself for a NONE-auth URL, so dev05's explicit permission is
  stored twice and destroy hangs. `tfrun._sim_dedupe_lambda_statements` removes the extra copy.
* moto knows AWS-managed policies (`AdministratorAccess`, ...) only with
  `MOTO_IAM_LOAD_MANAGED_POLICIES=true`, which the simulator environment sets.

### D-016 "Read denied" is not "nothing there"
**Chose:** `Collector.safe()` takes separate `default` (error) and `missing` (NoSuch*) values. A
denied `GetBucketPolicy` marks the policy unknown → paths through it are `possible` and a gap is
reported. **Found by:** a test; the first version returned "" on every error, i.e. counted a denied
read as "no policy" (= safe), breaking the CLAUDE.md rule.

### D-017 Secret ARNs in deny fixes use the `-??????` suffix pattern
Secrets Manager appends 6 random characters to secret ARNs, unknown at plan time. Deny fixes use
`arn:...:secret:<name>-??????` so they still match after apply (the predicted `-PbPlan` ARN would
not). Covered by a test.

### D-018 PR check: no secrets, no network, split comment workflow
**Chose:** `pull_request` (never `pull_request_target`) runs the scan with read-only token and no
secrets; Terraform runs with a CLI config that allows only the AWS provider from a local mirror
(`direct { exclude = ["*/*/*"] }`), so a PR cannot pull `hashicorp/external` and run code during
plan. A separate `workflow_run` workflow (base-branch code only) posts the comment from the
uploaded artifact after validating the PR number and the comment marker.
**Alternative:** one workflow with `pull_request_target`. **Why:** that runs with a write token on
untrusted code: the classic "pwn request". Trade-off: two workflows, comment appears a bit later.

### D-019 Fix proofs fall back to the top path
When no path is high-risk (e.g. `possible` chains scoring < 50), the fix plan is empty; `fix` then
targets the highest-scoring path instead of proposing nothing. Found during evaluation (4 scenarios
had no proof candidate).

### D-020 Evaluation: held-out first run is frozen
`eval/run_eval.py` writes `results/heldout_first_run.json` once and never overwrites it, so later
changes cannot quietly erase the first held-out result. Ground truth is never edited to match.

### D-021 A path can need several fixes together
**Found during evaluation (held-out h03):** a user with three independent ways to admin had no
single fix, so the selector, which only counted single-fix breaks, reported 32% for top 1, 3 and
5 alike. **Chose:** a fix set breaks a path if some hop has every alternative edge removed; exact
search and greedy both use this. **Trade-off:** greedy loses its `1 − 1/e` guarantee for multi-fix
paths, so it is labelled only "approximate".
