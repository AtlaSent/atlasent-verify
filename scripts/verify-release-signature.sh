#!/usr/bin/env bash
# Verify the keyless cosign signature on one atlasent-verify release file.
#
#   scripts/verify-release-signature.sh <file> [<file>.sig] [<file>.pem]
#
# Both checks must pass:
#
#   1. cosign verify-blob checks the signature, the Fulcio certificate chain
#      and the Rekor entry, and requires a certificate issued to this repo's
#      release.yml for a v* tag. The owner may be AtlaSent-Systems-Inc, the
#      organization's name until the 2026-09-21 rename (v0.1.0 was signed
#      then), or AtlaSent.
#   2. tools/release-cert-check requires the same certificate to name this
#      repository and its owner by GitHub's immutable IDs. Anyone can claim a
#      renamed organization's old name, so check 1 alone would also accept a
#      signature made in a squatter's AtlaSent-Systems-Inc/atlasent-verify.
#
# Needs cosign and Go on PATH. Exit status is non-zero if either check fails.
set -euo pipefail

if [ $# -lt 1 ] || [ $# -gt 3 ]; then
  echo "usage: $0 <file> [<file>.sig] [<file>.pem]" >&2
  exit 2
fi
abs() { (cd "$(dirname "$1")" && printf '%s/%s\n' "$PWD" "$(basename "$1")"); }
blob=$(abs "$1")
sig=$(abs "${2:-$1.sig}")
cert=$(abs "${3:-$1.pem}")
root=$(cd "$(dirname "$0")/.." && pwd)

identity='^https://github\.com/(AtlaSent-Systems-Inc|(?i:atlasent))/atlasent-verify/\.github/workflows/release\.yml@refs/tags/v[0-9][0-9A-Za-z.+-]*$'

cosign verify-blob \
  --certificate-identity-regexp "$identity" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --signature "$sig" \
  --certificate "$cert" \
  "$blob"

(cd "$root" && go run ./tools/release-cert-check "$cert")
