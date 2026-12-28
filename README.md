# PathBreaker

A **read-only** attack-path scanner for a small AWS footprint (IAM, EC2/VPC, S3, Lambda, Secrets
Manager). It finds misconfigurations, models how they **chain** into attack paths, ranks the paths
with a documented score and evidence for every step, picks the **smallest set of fixes** that
breaks the most risk, proves each templated fix by re-planning, and runs as a Terraform PR check
that fails **only when a change opens a new high-risk path**.

It is a student portfolio project. The ideas are not new: Prowler (Attack Paths), PMapper,
Cartography and commercial CNAPPs already model attack paths. What this project tries to do well
is be small, explainable end to end, honest about what it cannot see, and measured against ground
truth written before the code.

Everything runs **without an AWS account**: scenarios are deployed into a local AWS simulator
(moto) with real Terraform, and scanned with the same read-only collectors that would scan AWS.

## Quick start

```bash
make setup        # Python 3.12 venv with pinned dependencies (uv)
make tools        # Terraform 1.17.3 + AWS provider, SHA256-verified, into .tools/
make demo         # offline: scan, PR check FAIL then PASS, a proven fix (~10 s)
make sim          # deploy two scenarios into moto, scan them live, destroy, verify nothing is left
make check        # ruff + mypy --strict + pytest + repo hygiene
make eval         # regenerate every number in the Results section below
```

Single commands:

```bash
pathbreaker scan-plan scenarios/dev/dev01-public-ec2-to-s3/plan.json -o out   # analysis.json, report.html, results.sarif
pathbreaker diff infra scenarios/pr/unsafe-public-app                         # exit 1: new high-risk path
pathbreaker fix scenarios/dev/dev01-public-ec2-to-s3 -o fix-out              # proven fix + PR body (never applies)
pathbreaker sim run scenarios/dev/dev05-lambda-url-to-secret                  # deploy → scan → destroy → verify-empty
```

## How it works

```mermaid
flowchart LR
  subgraph inputs[Inputs: the only code that knows boto3 / Terraform]
    A[boto3 collectors<br/>Describe/Get/List only<br/>AccountGuard] --> N
    T[terraform plan / state JSON] --> N
  end
  N[Normalised inventory<br/>pydantic model] --> G[Graph<br/>networkx]
  G --> P[Paths<br/>entry → … → admin / sensitive data]
  P --> S[Score<br/>with breakdown]
  S --> F[Fix selection<br/>exact or greedy]
  F --> R[Reports<br/>HTML · JSON · SARIF · PR comment]
  F --> X[Fix templates<br/>fmt · validate · plan · re-graph]
```

`src/pathbreaker/core/` never imports boto3 or Terraform code (a test enforces it), so the same
engine answers "what is exposed now" (live scan) and "what will this change expose" (plan).

**Edges are evaluated, not pattern-matched.** IAM edges come from a policy evaluator with explicit
deny, resource policies, trust policies, permission boundaries and conditions; network edges need
a public IP, an internet-gateway route, a security group *and* the network ACL (inbound and the
ephemeral return). Anything that cannot be decided (a condition key, an unknown plan value, a
denied read) is **`possible`**, never "safe".

### A real path from `scenarios/dev/dev01`

```
internet → ec2:dev01-web → role:dev01-web-role → s3:pb-dev01-customer-data → data (restricted)
score 81 (high) = 100 × exposure 1.0 × impact 1.0 × confidence 1.0 × length 0.9^(3−1)
```

| step | rule | evidence (abridged) |
|---|---|---|
| internet → instance | NET-001 | public IPv4; route `0.0.0.0/0` → IGW; SG allows tcp/443 from anywhere; NACL allows in and replies out; *whether anything listens is not assessed* |
| instance → role | CMP-001 | instance profile `dev01-web-profile`; credentials reachable via IMDS |
| role → bucket | DATA-001 | inline policy `read-customer-data` allows `s3:GetObject` on the bucket's objects |
| bucket → data | DATA-005 | tagged `DataClassification=restricted` |

![HTML report for dev01: graph on the left, path evidence and score breakdown on the right](docs/img/report-dev01.png)

The full report is in `docs/sample/dev01/` (HTML, JSON, SARIF).

Best single fix (optimal, removes 100% of high-risk score): an explicit deny of `s3:GetObject` for
the role, generated as an additive Terraform file and proven by re-planning.

### Score

`score = 100 × exposure × impact × 0.7^(possible edges) × 0.9^(hops − 1)`, bands: high ≥ 50,
medium ≥ 25. Exposure: internet 1.0, an IAM user 0.6 (the attacker first needs its credentials).
Impact: account admin or restricted data 1.0, confidential data 0.8. Each report shows the
breakdown; the weights are documented, not tuned. Details and the rationale: `docs/ARCHITECTURE.md`, decisions: `docs/DECISIONS.md`.

### Path types (v1)

| type | example |
|---|---|
| internet → instance → role → data | dev01 |
| `iam:PassRole` + compute → admin role | dev02 |
| role-assumption chain → admin | dev03, dev07 (MFA condition → `possible`) |
| self-edit of IAM policies → admin | dev04 |
| public Lambda URL → function role → secret | dev05 |
| public bucket → data | dev06 |

### Fix selection

Each edge carries the fixes that would remove it; a path breaks when every alternative edge of one
hop is removed (sometimes that takes several fixes together). Choosing `k` fixes that remove the
most high-risk score is a max-coverage problem: solved **exactly** by enumeration when
`C(n, k) ≤ 200 000`, otherwise **greedily** (≥ 63% of optimal only when every path has a
single-fix break); the output says which. Templated fixes (explicit IAM
deny, no public IP, Lambda URL IAM auth, S3 Block Public Access) are written as new files or
`*_override.tf`, then `terraform fmt`, `validate` and `plan` run and the graph is rebuilt from the
new plan; a fix is only "proven" if the targeted paths are gone and no new path appeared.
Everything else gets written guidance instead of a PR. PathBreaker never merges or applies.

### PR check

`.github/workflows/pr-check.yml` runs on `pull_request` with no secrets and a read-only token,
plans base and head offline (placeholder credentials, only the AWS provider from a local mirror, so
a PR cannot pull in `hashicorp/external` and run code), and fails only on **new** high-risk paths.
A separate `workflow_run` workflow posts the comment. See `docs/THREAT_MODEL.md`.

## Results

These numbers are generated by `make eval` from `results/*.json`; nothing in this block is
typed by hand. Method: `docs/EVALUATION.md` (written before the detection code; its change log
explains every miss and every simulator false positive). The scenarios are small and were
written for this project, so the numbers show the tool behaves as designed on known cases.
They are not an estimate of accuracy on real accounts. Tool A runs on three inputs: the Terraform
plan (A-plan), the state after applying into the simulator (A-state) and the live boto3
collectors against the simulator (A-live).

<!-- results:start (generated by eval/render_summary.py; do not edit) -->
Generated 2026-12-28 06:16 UTC from `results/*.json` by `make eval`. Scenarios: 13 dev (7 vulnerable, 6 safe look-alikes) and 11 held-out (adapted from IAM Vulnerable and CloudGoat; not used for tuning). Simulated cloud: moto 5.2.7; Terraform v1.17.3; AWS provider 6.75.0; Prowler 5.55.0.

### Attack paths (exact ordered node match)

| tool | set | expected paths (n) | TP | FP | FN | precision | recall | confidence agrees |
|---|---|---:|---:|---:|---:|---:|---:|---|
| A-plan (terraform plan JSON) | dev | 8 | 8 | 0 | 0 | 1.00 | 1.00 | 1/1 |
| A-plan (terraform plan JSON) | heldout | 15 | 14 | 0 | 1 | 1.00 | 0.93 | 2/2 |
| A-state (applied into simulator, state JSON) | dev | 8 | 8 | 1 | 0 | 0.89 | 1.00 | 1/1 |
| A-state (applied into simulator, state JSON) | heldout | 15 | 14 | 0 | 1 | 1.00 | 0.93 | 2/2 |
| A-live (boto3 collectors against simulator) | dev | 8 | 8 | 1 | 0 | 0.89 | 1.00 | 1/1 |
| A-live (boto3 collectors against simulator) | heldout | 15 | 14 | 0 | 1 | 1.00 | 0.93 | 2/2 |
| B Prowler CLI | all | | | | | n/a | n/a | Prowler CLI does not report attack paths |

### False positives on safe look-alike scenarios

| tool | safe scenarios (n) | scenarios with any path | paths reported |
|---|---:|---:|---:|
| A-plan (terraform plan JSON) | 6 | 0 | 0 |
| A-state (applied into simulator, state JSON) | 6 | 1 | 1 |
| A-live (boto3 collectors against simulator) | 6 | 1 | 1 |

### Misconfigurations (category + resource match), dev + held-out

| tool | expected (n) | TP | FP | FN | precision | recall |
|---|---:|---:|---:|---:|---:|---:|
| A-plan (terraform plan JSON) | 35 | 34 | 0 | 1 | 1.00 | 0.97 |
| A-state (applied into simulator, state JSON) | 35 | 34 | 1 | 1 | 0.97 | 0.97 |
| A-live (boto3 collectors against simulator) | 35 | 34 | 1 | 1 | 0.97 | 0.97 |
| B Prowler CLI (same simulator deployment) | 35 | 35 | 6 | 0 | 0.85 | 1.00 |

Per category (precision / recall, n = expected):

| category | n | A-plan | A-state | A-live | B Prowler CLI |
|---|---:|---|---|---|---|
| SG_OPEN_TO_INTERNET | 4 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 |
| INSTANCE_PUBLIC_IP | 5 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 |
| S3_PUBLIC_READ | 1 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 |
| IAM_ADMIN_EQUIVALENT | 9 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 |
| IAM_PRIVESC_PERMISSION | 15 | 1.00 / 0.93 | 0.93 / 0.93 | 0.93 / 0.93 | 0.71 / 1.00 |
| LAMBDA_PUBLIC | 1 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 | 1.00 / 1.00 |

### Where Prowler does better

Categories where Prowler (B) scores better than PathBreaker A-live on the same deployment: `IAM_PRIVESC_PERMISSION`.
Prowler ran 2784 check results per scenario (median) across five services, far broader than PathBreaker's six categories; that breadth is not scored here. Its `ec2_instance_internet_facing_with_instance_profile` check (closest to an attack path, not in the pre-registered mapping) fired 5 time(s).
Prowler findings that could not be mapped to a node: 0. Error lines in Prowler output (mostly moto APIs that are not implemented): 0; see `results/sim_mode.json`.

### Scan time

| step | median seconds | n |
|---|---:|---:|
| A-plan: parse plan JSON + build graph + paths + fixes (per scenario, median of 5) | 0.001 | 24 |
| A-live: collect from simulator (per scenario, median of 5) | 0.331 | 24 |
| B: Prowler, 5 services (per scenario) | 38.8 | 24 |
| simulator: terraform apply | 28.3 | 24 |
| simulator: terraform destroy | 10.8 | 24 |

Simulator runs completed: 24/24. Verify-empty after destroy: 24/24 left nothing behind.
Machine: Linux-6.18.44-fc-v5796-x86_64-with-glibc2.39, 4 CPUs. Simulator timings measure moto, not AWS.

### Fix selection on the merged estate

All vulnerable dev and held-out scenarios merged into one account: 1873 paths, 62 high-risk.

| fixes | method | high-risk paths broken | high-risk score removed |
|---:|---|---:|---:|
| top 1 | optimal | 6.5% | 7.0% |
| top 3 | approximate (greedy) | 19.4% | 20.6% |
| top 5 | approximate (greedy) | 32.3% | 33.2% |

Per scenario (each vulnerable scenario with a high-risk path as its own account, n = 14): top 1: median 100%, min 32%; top 3: median 100%, min 68%; top 5: median 100%, min 68%. The merged estate is lower because merging puts admin-capable principals and data from different scenarios into one account, which creates many independent paths.

Fix proofs (top-1 fix per vulnerable scenario, fmt + validate + plan + rebuilt graph): 18/18 proven; 18/18 had a templated fix. Not proven: none.

### PR check

Verdict accuracy: 5/5 PR cases (new-path sets exact in 5/5).

### Not run

* Tool C, Prowler Attack Paths: not run: requires Prowler App (API, UI, Neo4j) and a real AWS account.
* IAM policy simulator cross-check: needs a real account (`eval/iam_simulator_check.py`, not run).

### Held-out misses (A-plan), not tuned away

* `heldout/h06-iamv-add-user-to-group` (A-plan): missed 1, false positives 0

<!-- results:end -->

## Limitations (read before trusting a "no paths" result)

* **Not modelled:** SCPs and RCPs, session policies, cross-account trust beyond "outside
  principal", KMS key policies, VPC endpoints and endpoint policies, VPC peering / transit gateway,
  IPv6-only routing details, S3 access points, EKS/ECS, and services outside the five above.
  Unmodelled resource types in a plan are listed as "not assessed".
* **The simulator does not enforce IAM**, and it is not a perfect copy of AWS. moto accepts every
  call, so a simulator run proves the collectors read the deployment correctly, not that an
  attacker could act. It also drops some data (user permissions boundaries; instance security
  groups in Terraform state), which shows up as false positives in the simulator rows below;
  `docs/EVALUATION.md` lists each one. AWS's policy
  simulator cross-check (`eval/iam_simulator_check.py`) needs a real account and was not run.
* **Plan values that are unknown until apply** (ARNs, computed policies) make edges `possible`;
  `scan-plan --resolve` applies into the throw-away simulator to resolve them.
* **Sensitivity comes from tags.** An untagged bucket is `internal`; an unreadable tag set is a
  reported gap and the bucket is still treated as `internal`.
* **Assume-breach on hosts:** an open port on a public instance counts as an entry point even if
  nothing listens; PathBreaker does not probe.
* The score is a simple, documented heuristic, not a probability.
* Held-out scenarios are adapted from IAM Vulnerable and CloudGoat, but they are still a small
  set written for these five services; results will not transfer to large real estates.

## Safety

Read-only collectors (`Describe*`/`Get*`/`List*` only, enforced at runtime and by a static test),
every AWS session behind an account allowlist (`PATHBREAKER_ALLOWED_ACCOUNTS`) that also refuses
root, loopback-only simulator endpoints, no credentials in forked-PR runs, HTML reports with a
strict CSP and no `innerHTML`. The optional real-AWS lab (`lab/`) has never been applied; its
wrapper requires the budget alert and a typed "yes". Costs: `docs/COSTS.md`.

## Repository map

| path | what |
|---|---|
| `src/pathbreaker/core/` | model, policy evaluator, network reachability, graph, paths, score, fix selection |
| `src/pathbreaker/inputs/` | Terraform plan/state normaliser; boto3 collectors + AccountGuard |
| `src/pathbreaker/report/` | HTML (Cytoscape, vendored + hashed), SARIF, Markdown PR comment |
| `src/pathbreaker/fixgen.py` | fix templates and proofs |
| `src/pathbreaker/sim.py`, `tfrun.py` | moto simulator, guarded Terraform runner |
| `scenarios/` | dev, held-out and PR scenarios with ground truth |
| `eval/`, `results/` | evaluation runner and its outputs |
| `lab/` | optional real-AWS lab (bootstrap with budget + roles), never applied |
| `docs/` | architecture, threat model, decisions, evaluation protocol, costs |

Licence: MIT. Held-out scenarios keep their original licences (IAM Vulnerable: MIT; CloudGoat: BSD-3-Clause).
