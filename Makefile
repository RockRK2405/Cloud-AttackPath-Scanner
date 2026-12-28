PY      := .venv/bin/python
PB      := .venv/bin/pathbreaker
SIM_SCENARIOS ?= scenarios/dev/dev01-public-ec2-to-s3 scenarios/dev/dev05-public-lambda-secret

.PHONY: setup tools check lint type test hygiene demo sim plans eval lab-plan lab-deploy lab-destroy lab-verify-empty clean

setup:            ## venv + pinned deps (uv, Python 3.12)
	uv venv -p 3.12 .venv
	uv pip install -p .venv -e '.[dev]'

tools:            ## pinned Terraform + AWS provider into .tools/ (checksums verified)
	bash scripts/bootstrap_terraform.sh

lint:
	.venv/bin/ruff check src tests scripts eval
	.venv/bin/ruff format --check src tests scripts eval

type:
	.venv/bin/mypy
	.venv/bin/mypy eval

test:
	.venv/bin/pytest

hygiene:
	$(PY) scripts/check_repo_hygiene.py

check: lint type test hygiene   ## everything CI runs

demo:             ## offline demo: no AWS (Terraform optional)
	$(PB) demo

sim:              ## deploy lab scenarios into moto, scan live, destroy, verify empty
	$(PB) sim run $(SIM_SCENARIOS) --out out/sim

plans:            ## regenerate scenarios/**/plan.json (offline, placeholder credentials)
	$(PY) scripts/make_plans.py

eval:             ## write results/*.json and results/summary.md
	$(PY) eval/run_eval.py

# ---- real AWS lab: written, never run by automation (see lab/README.md) ----------------------
lab-plan:
	bash lab/deploy.sh plan

lab-deploy:       ## shows the plan + cost estimate and asks for a typed "yes"
	bash lab/deploy.sh apply

lab-destroy:
	bash lab/deploy.sh destroy

lab-verify-empty: ## read-only: lists anything tagged Project=pathbreaker
	bash lab/deploy.sh verify-empty

clean:
	rm -rf out scan-output pr-check fix-output sim-output .pytest_cache .mypy_cache .ruff_cache
