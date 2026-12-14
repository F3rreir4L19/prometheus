#!/usr/bin/env bash
# Check the FX-6300 systemd units with systemd-analyze, without installing them. The worker path
# is pointed at /usr/bin/true so the check does not need a release build.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp "$root"/deploy/fx6300/systemd/* "$work"/
sed -i 's#/usr/local/bin/prometheus-worker#/usr/bin/true#g' "$work"/*.service
cd "$work"
systemd-analyze verify --man=no ./*.service ./*.timer
# Exposure is 0.0 (locked down) to 10.0; the threshold is in tenths. The units ship at 1.2 or
# less, so anything above 2.0 means an edit weakened the sandbox.
status=0
for unit in ./*.service; do
  if ! systemd-analyze security --offline=yes --threshold=20 "$unit" | tail -1; then
    echo "unit exposure above 2.0: $unit" >&2
    status=1
  fi
done
exit "$status"
