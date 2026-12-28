# PathBreaker architecture

PathBreaker is a **defensive, read-only** AWS attack-path scanner. It finds misconfigurations,
models how they chain into attack paths, ranks the paths, picks the smallest set of fixes that
breaks the most high-risk paths, checks Terraform pull requests for *new* paths, and proposes
verified Terraform fixes.

It does not claim attack-path graphs are new: Prowler (Attack Paths), PMapper, Cartography and
others already build them. The parts this project focuses on are **fix selection**, the
**Terraform PR check** and **verified fix proposals**.

## Pipeline

```
           ┌──────────────────────┐      ┌───────────────────────────┐
 live AWS ─┤ inputs/aws (boto3)   │      │ inputs/terraform          ├─ terraform show -json
 or moto   │ account guard,       │      │ plan JSON → resources,    │
 simulator │ pagination, retries, │      │ references resolved,      │
           │ access-denied → gap  │      │ unknown values kept       │
           └─────────┬────────────┘      └────────────┬──────────────┘
                     └──────────────┬─────────────────┘
                                    ▼
                    core/model.py  Inventory (Pydantic)   ← one shared resource model
                                    ▼
                    core/graph.py  build graph (rules → edges with evidence)
                      ├─ core/iam.py      policy evaluation (tri-state)
                      └─ core/network.py  reachability (IP + routes + SG + NACL)
                                    ▼
                    core/paths.py   enumerate simple paths entry → target
                                    ▼
                    core/scoring.py score with a visible breakdown
                                    ▼
                    core/fixes.py   choke points + fix selection (exact or greedy)
                                    ▼
                    report/         HTML (Cytoscape.js, self-contained), JSON, SARIF
```

`core/` never imports boto3, botocore or Terraform code, so the whole analysis is tested offline.
A test (`tests/test_core_isolation.py`) enforces this.

## Inputs

| Input | Module | Used by |
|---|---|---|
| Live AWS account (real or simulated by moto) | `pathbreaker.inputs.aws` | `scan` |
| Terraform plan JSON (`terraform show -json`) | `pathbreaker.inputs.terraform` | `scan-plan`, `diff`, PR check, fix verification |
| Saved inventory JSON | `pathbreaker.core.model` | offline demo, tests |

Both inputs produce the same `Inventory`. Values that are not known (for example an instance's
public IP before apply, or an AWS-managed policy we have no copy of) are stored as `None` and
treated as **unknown**, never as safe.

### Simulated cloud

The user has no AWS account for this project, so the "live" path is exercised against
[moto](https://github.com/getmoto/moto) running as a local HTTP server on `127.0.0.1`.
`pathbreaker sim run` runs the **real** `terraform apply` with the real AWS provider (its
endpoints pointed at the loopback server; `tfrun.require_local_endpoint` refuses anything else),
scans with the **same boto3 collectors** used for a real account, runs `terraform destroy`, and
lists what is left (read-only). The collectors have no simulator branch; the only
simulator-specific code is in `AccountGuard` (an s3control host-prefix rewrite, active only with a
custom endpoint) and `tfrun._sim_bucket_tags` (D-015). Fidelity limits: moto does not enforce IAM
and implements some APIs partially; see [Limitations](#limitations-of-v1).

## Graph

`networkx.MultiDiGraph`. Every node has a stable id derived from names, so a plan scan and a live
scan of the same lab give the same ids.

| Node kind | Id format | Notes |
|---|---|---|
| internet | `internet` | the anonymous outside world |
| EC2 instance | `ec2:<Name tag or instance id>` | |
| security group | `sg:<group name>` | context node (drawn, not traversed) |
| subnet | `subnet:<Name tag or id>` | context node |
| IAM user | `user:<name>` | entry point (stolen-credential threat) |
| IAM role | `role:<name>` | |
| Lambda function | `lambda:<name>` | |
| S3 bucket | `s3:<bucket>` | |
| secret | `secret:<name>` | |
| sensitive data | `data:s3:<bucket>`, `data:secret:<name>` | target |
| account admin | `admin` | target: admin-equivalent control of the account |

| Edge kind | Meaning |
|---|---|
| `can_reach` | network reachability (internet → instance, internet → public Lambda URL) |
| `runs_as` | compute runs with a role's credentials |
| `can_assume` | `sts:AssumeRole` allowed by both identity policy and trust policy |
| `can_escalate_to` | privilege escalation (PassRole + compute, policy edits, credential takeover, admin-equivalent) |
| `can_read` | read data (S3 GetObject, Secrets Manager GetSecretValue, public bucket) |
| `can_write` | write/modify (S3 PutObject, Lambda UpdateFunctionCode) |
| `stores` | structural: bucket/secret holds sensitive data (added; see DECISIONS D-007) |
| `context` | structural: instance → SG / subnet, for drawing only; never traversed |

Every traversable edge has `rule` (the rule id that created it), `confidence`
(`confirmed` | `possible`), `evidence` (a list of human-readable facts with the resource and
policy statement that justifies them) and `fix_keys` (the fixes that would, each on its own,
remove the edge).

## Paths

* **Entry points:** `internet`, and every IAM user that is *not* already admin-equivalent
  (assumes the user's credentials are stolen; admin users are reported as a misconfiguration).
* **Targets:** `admin` and every `data:*` node with sensitivity `confidential` or `restricted`.
* Simple paths up to 6 hops, found with `networkx.all_simple_paths`.
* A path that starts at a user must contain at least one privilege-gaining edge
  (`can_assume`, `can_escalate_to`, `can_write`, `runs_as`); a user reading data it was granted
  directly is a finding, not an attack path.
* A `stores` edge is only followed when the bucket/secret was entered by `can_read`.

## Scoring

```
score = 100 × exposure × impact × confidence × length
exposure   = 1.0 internet entry, 0.6 IAM-user entry (needs stolen credentials)
impact     = 1.0 admin or restricted data, 0.8 confidential data
confidence = 0.7 ^ (number of "possible" edges)
length     = 0.9 ^ (attack hops − 1)        (stores edges are not counted as hops)
band       = high ≥ 50, medium ≥ 25, low < 25
```

The report always shows the four factors, not just the total. Details and worked examples are in
`src/pathbreaker/core/scoring.py`.

## Fix selection

Each edge lists fix keys; applying any one of them removes the edge. Between two nodes there can
be several alternative edges (e.g. a user can reach admin by `PutUserPolicy` *or* by
`AttachUserPolicy`), so a set of fixes breaks a path when, for some hop, every alternative edge
is removed by at least one chosen fix. Choosing *k* fixes that break the largest total score of
high-risk paths generalises the **maximum coverage problem** (NP-hard).

* If the number of combinations `C(n, k)` is at most 200 000, PathBreaker checks every
  combination and the result is **optimal**.
* Otherwise it uses greedy selection (pick the fix that breaks the most remaining score; ties
  broken by progress on hops that need several fixes), labelled **approximate**. When every path
  can be broken by a single fix this is plain max-coverage and greedy reaches at least
  `1 − 1/e ≈ 63%` of the optimum; when paths need several fixes there is no such guarantee.
* Choke points are fix keys and nodes ranked by how much high-risk score passes through them.

## PR check

1. Check out base and head; run `terraform plan` on each with **placeholder credentials and all
   AWS calls skipped** (`skip_credentials_validation`, `skip_requesting_account_id`,
   `skip_metadata_api_check`, `-refresh=false`). No AWS credentials exist in the job, so forked
   PRs cannot leak any. Terraform's CLI config allows only `hashicorp/aws` from a local,
   SHA256-verified mirror, so a PR cannot add a provider such as `hashicorp/external` that would
   run code during plan (D-018).
2. `pathbreaker diff base.json head.json` compares path signatures (node sequence).
3. The job fails only if a **new high-risk** path appears. A separate `workflow_run` job with a
   write token posts the comment; it never checks out or runs PR code.

## Fix proposals

Supported templates (anything else gets written guidance):

| Flaw | Template |
|---|---|
| bucket publicly readable | add/override `aws_s3_bucket_public_access_block` with all four flags on |
| instance gets a public IP | override `associate_public_ip_address = false` |
| Lambda URL with `authorization_type = "NONE"` | override to `AWS_IAM` |
| a principal has a dangerous permission (read, PassRole, AssumeRole, policy edit, …) | add an explicit-deny inline policy scoped to the exact action + resource |

Templates are written as new `pathbreaker_fix*.tf` files and Terraform
[override files](https://developer.hashicorp.com/terraform/language/files/override), so the
user's own HCL is never rewritten by a regex. Before a PR is proposed: `terraform fmt -check`,
`terraform validate`, `terraform plan`, then the graph is rebuilt from the new plan; the PR is
only proposed if the target paths are gone **and** no new path appeared. Nothing is merged or
applied automatically.

## Limitations of v1

See `README.md#limitations`, which is kept as the single list. Key ones: no SCPs / RCPs, no
cross-account trust evaluation beyond "external principal = possible", no KMS key policies, no
VPC endpoints / peering / transit gateways, no session policies, IPv6 only for `::/0` checks,
and the simulator (moto) does not enforce IAM, so live-mode results show the collectors work, not
that AWS would agree.
