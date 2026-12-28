# Labelled scenarios

* `dev/`: written for this project: one vulnerable scenario per path type + safe look-alikes.
* `heldout/`: adapted from public labs (IAM Vulnerable, MIT; CloudGoat, BSD-3-Clause). Not used
  while tuning rules. Each `ground_truth.yaml` says what was changed and why.
* `pr/`: Terraform change sets for the PR-check evaluation (`cases.yaml`).

Every scenario contains only resources. The provider block and `local.account_id` are injected by
`pathbreaker.tfrun` (plan mode: placeholder credentials, no AWS calls; sim mode: moto endpoints).
The account id is the synthetic `123456789012`. `ground_truth.yaml` was written before the
scanner was run on the scenario; see `docs/EVALUATION.md` for the match rules.
