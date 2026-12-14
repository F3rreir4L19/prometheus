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
for unit in ./*.service; do
  score="$(systemd-analyze security --offline=yes "$unit" | tail -1)"
  echo "$score"
  # Fail when an edit weakens a unit past "OK".
  case "$score" in
    *SAFE*|*OK*) ;;
    *) echo "unit exposure regressed: $unit" >&2; exit 1 ;;
  esac
done
