## Results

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

