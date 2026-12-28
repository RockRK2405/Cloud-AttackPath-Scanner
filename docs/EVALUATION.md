# Evaluation protocol

Written **before** detection code and before any tool was run. Changes after the first run are
listed at the bottom with the reason.

## Scenario sets

| Set | Location | Who wrote it | Purpose |
|---|---|---|---|
| dev | `scenarios/dev/` | us | one vulnerable scenario per path type + safe look-alikes; used while building |
| held-out | `scenarios/heldout/` | adapted from CloudGoat (BSD-3-Clause) and IAM Vulnerable (MIT) | not looked at while tuning rules; reduces the bias of grading our own flaws |
| pr | `scenarios/pr/` | us | base / unsafe change / fixed change, for PR-check accuracy |

Each scenario directory has `main.tf`, `ground_truth.yaml` (written before the scanner was run on
it) and the generated `plan.json`.

## Ground truth format

```yaml
id: dev-01
title: internet-exposed instance to sensitive S3 data
safe: false                 # true = look-alike, must produce no attack path
source: original            # or: "adapted from <lab>/<scenario>, <licence>"
expected_paths:
  - nodes: [internet, ec2:web, role:web-role, s3:pb-dev01-customers, data:s3:pb-dev01-customers]
expected_misconfigurations:
  - {category: SG_OPEN_TO_INTERNET, resource: sg:web-sg}
```

## What counts as a match (applied identically to every tool)

**Attack path.** A reported path matches an expected path if its **ordered node list is
identical**. Confidence (`confirmed`/`possible`) does not affect the match; confidence agreement is
reported separately. Each expected path can be matched at most once.
* TP = expected paths matched; FN = expected paths not matched; FP = reported paths that match
  nothing.
* Precision = TP / (TP + FP), recall = TP / (TP + FN). If a denominator is 0 the value is
  reported as `n/a`, never as 100%.

**Misconfiguration.** A reported finding matches if `(category, resource node id)` is equal.
Categories (only these are scored):

| Category | Meaning | Prowler checks mapped to it (see `eval/prowler_map.yaml`) |
|---|---|---|
| `SG_OPEN_TO_INTERNET` | SG ingress from `0.0.0.0/0` or `::/0` | `ec2_securitygroup_allow_ingress_from_internet_to_*` |
| `INSTANCE_PUBLIC_IP` | instance has a public IPv4 | `ec2_instance_public_ip` |
| `S3_PUBLIC_READ` | bucket readable by anyone | `s3_bucket_public_access`, `s3_bucket_policy_public_write_access`*, `s3_bucket_public_list_acl`, `s3_bucket_public_write_acl`* |
| `IAM_ADMIN_EQUIVALENT` | non-AWS-service principal has admin-equivalent permissions | `iam_aws_attached_policy_no_administrative_privileges`, `iam_customer_attached_policy_no_administrative_privileges`, `iam_inline_policy_no_administrative_privileges` |
| `IAM_PRIVESC_PERMISSION` | principal has a privilege-escalation permission set | `iam_policy_allows_privilege_escalation`, `iam_inline_policy_allows_privilege_escalation` |
| `LAMBDA_PUBLIC` | function URL with `NONE` auth or resource policy `Principal: *` | `awslambda_function_url_public`, `awslambda_function_not_publicly_accessible` |

\* write checks do not map to read exposure and are excluded from scoring; they are listed only to
show they were considered.

Prowler reports resources by ARN or id; they are mapped to our node ids by name
(`eval/normalize_prowler.py`). A Prowler `FAIL` on a resource is a reported finding; `PASS`,
`MANUAL` and errors are not.

**Safe scenarios:** every reported attack path in a `safe: true` scenario is a false positive.

## Metrics

* misconfiguration precision / recall (per category and overall)
* attack-path precision / recall (per path type and overall)
* false positives on safe scenarios (count of scenarios with ≥1 path, and number of paths)
* scan time (wall clock, median of 5 runs, machine noted)
* % of high-risk path score removed by the top 1, 3 and 5 fixes, and whether optimal
* PR check accuracy: fraction of PR cases where the pass/fail verdict equals the label

Every table shows `n` (number of scenarios / expected items).

## Tools compared

| Id | Tool | How it is run |
|---|---|---|
| A | PathBreaker | `pathbreaker scan-plan` on every plan, and `pathbreaker sim` (moto) on every deployable scenario |
| B | Prowler CLI checks | `prowler aws` against the moto server, limited to services `iam ec2 s3 awslambda secretsmanager` |
| C | Prowler Attack Paths | needs Prowler App + Neo4j + a real account; attempted only if it runs here |

**Like with like.** Prowler covers hundreds of checks across many services; we compare only the
six categories above and only on these scenarios. Prowler does not produce attack paths in the CLI,
so tool B gets `n/a` for path metrics rather than 0. Prowler running against moto is limited by
moto's API coverage; any check that errors is listed in `results/prowler_errors.json` and counted
as "not run", not as a miss by Prowler.

Tool versions and settings are written to `results/versions.json` on every run.

## Change log
* 2026-12-28: Prowler check `ec2_instance_internet_facing_with_instance_profile` (found in Prowler 5.55.0 after the protocol was written) is reported as informational only, not scored, so the pre-registered mapping is unchanged.
* 2026-12-28: tool A is split into A-plan, A-state and A-live (same engine, three inputs) so the simulator run is reported separately from plan mode.
* 2026-12-28: **h06 held-out miss, disputed but kept.** Ground truth expects
  `user:privesc13-AddUserToGroup-user → admin`. On review after the first run, the only group in
  the scenario (`privesc8-AttachGroupPolicy-group`) has no policies; the `AttachGroupPolicy`
  permission is attached to the privesc8 *user*. Joining that group grants nothing, so we believe
  the expected path is wrong (in the full IAM Vulnerable lab an admin group exists). Per the
  rules, ground truth is not edited and the result is counted as a miss.
* 2026-12-28: simulator-mode false positives come from moto fidelity, not the analysis, and are
  counted anyway: moto does not store **user** permissions boundaries (safe03 → admin path in
  A-state and A-live), and moto's state lists no instance security groups, which PathBreaker
  treats as "not assessed" (possible).
