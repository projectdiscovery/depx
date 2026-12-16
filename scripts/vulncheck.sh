#!/usr/bin/env bash
# Run govulncheck and allow the known unfixed OpenPGP finding.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
out="$tmp/out"

# go run reports every non-zero exit of the program as status 1, so build
# govulncheck and run it directly to read its own status (#43).
GOBIN="$tmp" go install golang.org/x/vuln/cmd/govulncheck@v1.3.0

status=0
"$tmp/govulncheck" ./... >"$out" 2>&1 || status=$?
cat "$out"

# govulncheck exits 3 when the code calls a vulnerable symbol, 0 when it calls
# none, and anything else on a load, database, or usage error.
if [[ "$status" -eq 0 ]]; then
	exit 0
fi
if [[ "$status" -ne 3 ]]; then
	echo "govulncheck: failed with exit status $status" >&2
	exit "$status"
fi

# OpenPGP is reached through the existing self-update implementation. The
# vulnerability database reports no fixed release.
allowed=(
	GO-2026-5932 # x/crypto openpgp (unmaintained)
)
for id in $(grep -oE 'GO-[0-9-]+' "$out" | sort -u); do
	ok=0
	for allow in "${allowed[@]}"; do
		if [[ "$id" == "$allow" ]]; then
			ok=1
			break
		fi
	done
	if [[ "$ok" -eq 0 ]]; then
		exit 1
	fi
done

echo
echo "govulncheck: ignoring ${allowed[*]} (unfixed OpenPGP finding)"
exit 0
