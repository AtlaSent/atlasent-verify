#!/usr/bin/env bash
# Self-test for verify-release-signature.sh, using v0.1.0's real CHECKSUMS.txt
# signature (testdata/release-signature/v0.1.0), which was made before the
# organization rename. Needs cosign, Go and network access to Sigstore's
# public Rekor and TUF repository.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
fx="$root/testdata/release-signature/v0.1.0"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0

# expect <pass|fail> <description> <command...>
expect() {
  local want=$1 name=$2 got
  shift 2
  if "$@" >"$work/out" 2>&1; then got=pass; else got=fail; fi
  if [ "$got" = "$want" ]; then
    echo "  ok   $name"
  else
    echo "  FAIL $name: wanted $want, got $got"
    sed 's/^/       /' "$work/out"
    failures=$((failures + 1))
  fi
}

# mutant <name> <file> <from> <to>: a copy of the repository with one
# literal replacement, refusing to continue if the replacement did not apply.
mutant() {
  local dir="$work/$1"
  mkdir -p "$dir"
  tar -C "$root" --exclude=.git -cf - . | tar -C "$dir" -xf -
  FROM=$3 TO=$4 python3 -I -c '
import os, sys
p = sys.argv[1]
s = open(p).read()
if s.count(os.environ["FROM"]) != 1:
    sys.exit("mutation did not apply exactly once to " + p)
open(p, "w").write(s.replace(os.environ["FROM"], os.environ["TO"]))
' "$dir/$2"
  echo "$dir"
}

echo "verify-release-signature.sh self-test"

expect pass "v0.1.0 CHECKSUMS.txt, signed under the pre-rename owner name" \
  "$root/scripts/verify-release-signature.sh" "$fx/CHECKSUMS.txt"

cp "$fx/CHECKSUMS.txt" "$work/CHECKSUMS.txt"
printf 'x' >>"$work/CHECKSUMS.txt"
expect fail "a CHECKSUMS.txt changed after signing" \
  "$root/scripts/verify-release-signature.sh" "$work/CHECKSUMS.txt" "$fx/CHECKSUMS.txt.sig" "$fx/CHECKSUMS.txt.pem"

expect fail "the signature presented for a different file" \
  "$root/scripts/verify-release-signature.sh" "$fx/CHECKSUMS.txt.sig" "$fx/CHECKSUMS.txt.sig" "$fx/CHECKSUMS.txt.pem"

# The identity's AtlaSent-Systems-Inc alternative is what admits v0.1.0.
m=$(mutant no-old-name scripts/verify-release-signature.sh 'AtlaSent-Systems-Inc|' '')
expect fail "mutant: identity without the pre-rename owner name refuses v0.1.0" \
  "$m/scripts/verify-release-signature.sh" "$fx/CHECKSUMS.txt"

# The script's result depends on the immutable-ID check, not only on cosign.
m=$(mutant other-repo-id internal/releasecert/releasecert.go 'RepositoryID = "1287044556"' 'RepositoryID = "1287044557"')
expect fail "mutant: requiring another repository ID refuses v0.1.0" \
  "$m/scripts/verify-release-signature.sh" "$fx/CHECKSUMS.txt"

if [ "$failures" -ne 0 ]; then
  echo "self-test FAILED ($failures)"
  exit 1
fi
echo "self-test passed."
