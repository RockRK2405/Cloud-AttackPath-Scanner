#!/usr/bin/env bash
# Install the pinned Terraform CLI and AWS provider into .tools/ (gitignored), verifying SHA-256
# checksums published by HashiCorp. Providers are served from a local filesystem mirror, and
# direct installation of any other provider is disabled. Untrusted Terraform in a PR therefore
# cannot pull in providers such as hashicorp/external, which runs programs during plan.
# See docs/DECISIONS.md D-004.
set -euo pipefail
export CHECKPOINT_DISABLE=1

TF_VERSION="${TF_VERSION:-1.17.3}"
AWS_VERSION="${AWS_VERSION:-6.75.0}"
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$(uname -m)" in x86_64) ARCH=amd64 ;; aarch64|arm64) ARCH=arm64 ;; *) echo "unsupported arch"; exit 1 ;; esac

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TOOLS="$ROOT/.tools"
MIRROR="$TOOLS/mirror/registry.terraform.io/hashicorp/aws"
mkdir -p "$TOOLS" "$MIRROR"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

fetch() {  # url dest
  curl -fsSL --retry 4 --retry-delay 2 -o "$2" "$1"
}

verify() {  # sums-file zip-name zip-path
  local want
  want="$(grep " $2\$" "$1" | cut -d' ' -f1)"
  [ -n "$want" ] || { echo "no checksum for $2"; exit 1; }
  echo "$want  $3" | sha256sum -c - >/dev/null || { echo "checksum mismatch for $2"; exit 1; }
  echo "verified $2"
}

if [ ! -x "$TOOLS/terraform" ] || ! "$TOOLS/terraform" version | grep -q "v$TF_VERSION"; then
  base="https://releases.hashicorp.com/terraform/$TF_VERSION"
  zip="terraform_${TF_VERSION}_${OS}_${ARCH}.zip"
  fetch "$base/$zip" "$TMP/$zip"
  fetch "$base/terraform_${TF_VERSION}_SHA256SUMS" "$TMP/tf.sums"
  verify "$TMP/tf.sums" "$zip" "$TMP/$zip"
  python3 -c "import zipfile,sys; zipfile.ZipFile(sys.argv[1]).extract('terraform', sys.argv[2])" "$TMP/$zip" "$TOOLS"
  chmod +x "$TOOLS/terraform"
fi

pzip="terraform-provider-aws_${AWS_VERSION}_${OS}_${ARCH}.zip"
if [ ! -f "$MIRROR/$pzip" ]; then
  base="https://releases.hashicorp.com/terraform-provider-aws/$AWS_VERSION"
  fetch "$base/$pzip" "$TMP/$pzip"
  fetch "$base/terraform-provider-aws_${AWS_VERSION}_SHA256SUMS" "$TMP/p.sums"
  verify "$TMP/p.sums" "$pzip" "$TMP/$pzip"
  mv "$TMP/$pzip" "$MIRROR/$pzip"
fi

cat > "$TOOLS/tfrc" <<EOF
provider_installation {
  filesystem_mirror {
    path    = "$TOOLS/mirror"
    include = ["registry.terraform.io/hashicorp/aws"]
  }
  direct {
    exclude = ["*/*/*"]
  }
}
disable_checkpoint = true
EOF
"$TOOLS/terraform" version | head -1
echo "provider mirror: $MIRROR/$pzip"
