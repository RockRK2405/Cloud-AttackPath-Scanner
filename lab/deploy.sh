#!/usr/bin/env bash
# Real-AWS lab wrapper. NEVER run by CI or by an AI agent: it needs a human at a terminal.
#
#   lab/deploy.sh plan           terraform plan, show cost estimate
#   lab/deploy.sh apply          plan + cost estimate, then asks you to type "yes"
#   lab/deploy.sh destroy        asks you to type "yes", then destroys
#   lab/deploy.sh verify-empty   read-only: lists anything still tagged Project=pathbreaker
#
# Before every operation: the caller's account must be in PATHBREAKER_ALLOWED_ACCOUNTS, the caller
# must not be root, and (for apply) the budget alert from lab/bootstrap must exist.
set -euo pipefail
export CHECKPOINT_DISABLE=1

ACTION="${1:-}"
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
ENV_DIR="$HERE/env"
REGION="${AWS_REGION:-us-east-1}"
TF="${PATHBREAKER_TERRAFORM:-$ROOT/.tools/terraform}"
[ -x "$TF" ] || TF="$(command -v terraform)"

die() { echo "lab: $*" >&2; exit 1; }

guard() {
  [ -n "${PATHBREAKER_ALLOWED_ACCOUNTS:-}" ] || die "PATHBREAKER_ALLOWED_ACCOUNTS is empty"
  local ident account arn
  ident="$(aws sts get-caller-identity --output json)" || die "no AWS credentials"
  account="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["Account"])' <<<"$ident")"
  arn="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["Arn"])' <<<"$ident")"
  case ",${PATHBREAKER_ALLOWED_ACCOUNTS// /}," in
    *",$account,"*) ;;
    *) die "account $account is not in PATHBREAKER_ALLOWED_ACCOUNTS; stopping" ;;
  esac
  [[ "$arn" == *":root" ]] && die "refusing to run as the root user"
  [[ "$arn" == *":user/"* ]] && echo "lab: warning: long-lived IAM user credentials; prefer SSO / assumed role" >&2
  echo "lab: account $account ok, caller $arn"
}

budget_exists() {
  aws budgets describe-budgets --account-id "$1" --query "Budgets[?BudgetName=='pathbreaker-lab'] | length(@)" \
    --output text 2>/dev/null | grep -qx 1
}

confirm() {
  [ -t 0 ] || die "not an interactive terminal; refusing (a human must type yes)"
  local answer
  read -r -p "$1 Type yes to continue: " answer
  [ "$answer" = "yes" ] || die "not confirmed"
}

cost_note() {
  cat <<'EOF'
---- cost estimate (on-demand list prices, us-east-1; check the AWS pricing pages before you apply) ----
  1 x t4g.nano EC2 instance        ~ $0.0042 / hour
  1 x public IPv4 address           ~ $0.005  / hour
  S3 bucket with one tiny object    ~ $0.00
  IAM users / roles / policies      free
  No NAT gateway, load balancer, database or Secrets Manager secret.
  => about $0.02 for a 2-hour session; about $7 / month if forgotten (the budget alert fires at $2.50).
  Destroy with: make lab-destroy    Check nothing is left with: make lab-verify-empty
---------------------------------------------------------------------------------------------------------
EOF
}

init() {
  [ -n "${LAB_SUFFIX:-}" ] || die "set LAB_SUFFIX to a short random string (bucket names must be unique)"
  "$TF" -chdir="$ENV_DIR" init -input=false -no-color >/dev/null
}

case "$ACTION" in
  plan|apply)
    guard
    account="$(aws sts get-caller-identity --query Account --output text)"
    init
    "$TF" -chdir="$ENV_DIR" plan -input=false -no-color -var "region=$REGION" -var "suffix=$LAB_SUFFIX" -out=lab.tfplan
    cost_note
    if [ "$ACTION" = "apply" ]; then
      budget_exists "$account" || die "budget 'pathbreaker-lab' not found: apply lab/bootstrap first"
      confirm "Apply the plan above to account $account?"
      # guard again right before the change, in case the credentials changed while you read the plan
      guard
      "$TF" -chdir="$ENV_DIR" apply -input=false -no-color lab.tfplan
    fi
    rm -f "$ENV_DIR/lab.tfplan"
    ;;
  destroy)
    guard
    init
    "$TF" -chdir="$ENV_DIR" plan -destroy -input=false -no-color -var "region=$REGION" -var "suffix=$LAB_SUFFIX" \
      -out=lab-destroy.tfplan
    confirm "Destroy everything listed above?"
    # apply exactly the destroy plan that was shown, nothing computed afterwards
    "$TF" -chdir="$ENV_DIR" apply -input=false -no-color lab-destroy.tfplan
    rm -f "$ENV_DIR/lab-destroy.tfplan"
    ;;
  verify-empty)
    guard
    left="$(aws resourcegroupstaggingapi get-resources --region "$REGION" \
      --tag-filters Key=Project,Values=pathbreaker --query 'ResourceTagMappingList[].ResourceARN' --output text)"
    iam="$(aws iam list-roles --path-prefix /pathbreaker-lab/ --query 'Roles[].RoleName' --output text)
$(aws iam list-users --path-prefix /pathbreaker-lab/ --query 'Users[].UserName' --output text)"
    if [ -z "$(echo "$left$iam" | tr -d '[:space:]')" ]; then
      echo "lab: nothing left"
    else
      echo "lab: still present:"; echo "$left"; echo "$iam"; exit 1
    fi
    ;;
  *)
    die "usage: lab/deploy.sh plan|apply|destroy|verify-empty"
    ;;
esac
