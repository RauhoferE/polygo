#!/usr/bin/env bash
# Downloads a snapshot of the Go vulnerability database for offline use.
#
# usage: scripts/fetch-vulndb.sh [target-dir]    (default: scan/vulndb)
set -euo pipefail

target=${1:-scan/vulndb}
if [[ -e $target ]]; then
	echo "error: $target already exists; choose another directory or remove it first" >&2
	exit 1
fi

parent=$(dirname -- "$target")
mkdir -p -- "$parent"
# Next to the target, so that the final mv is atomic.
tmp=$(mktemp -d -- "$parent/.vulndb.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT

curl -fsSL --retry 3 --max-time 300 -o "$tmp/vulndb.zip" https://vuln.go.dev/vulndb.zip
unzip -q "$tmp/vulndb.zip" -d "$tmp/snapshot"
for f in index/db.json index/modules.json index/vulns.json; do
	[[ -s $tmp/snapshot/$f ]] || { echo "error: downloaded snapshot has no $f" >&2; exit 1; }
done
mv -- "$tmp/snapshot" "$target"

echo "snapshot:  $(find "$target/ID" -name 'GO-*.json' | wc -l) entries, $(cat "$target/index/db.json")"
echo "use it as: --vulndb file://$(realpath -- "$target")"
