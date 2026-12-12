#!/usr/bin/env bash
# Issue #2: peak RSS and wall time of Shadow Mode over growing synthetic datasets.
# Usage: scripts/bench-shadow.sh [workdir]
# Builds the x86-64 baseline release (same flags as the FX-6300 build) and prints a Markdown table.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=${1:-$(mktemp -d)}
mkdir -p "$work"
target=x86_64-unknown-linux-gnu
bin="$root/target/$target/release/prometheus-worker"

[ -x /usr/bin/time ] || { echo "GNU time (/usr/bin/time) is required" >&2; exit 1; }
cargo build --quiet --release --target "$target" -p prometheus-worker --manifest-path "$root/Cargo.toml"

scope() { # rules
  local rules=$1 file="$work/scope-$1.yaml"
  [ -f "$file" ] && { echo "$file"; return; }
  {
    printf 'version: 1\nsnapshot:\n  id: bench-%s\n  program_id: bench\n  source: manual_reviewed\n' "$rules"
    printf '  valid_from: 0\n  expires_at: 4102444800\n  rules:\n'
    awk -v n="$rules" 'BEGIN {
      for (i = 0; i < n; i++) {
        k = i % 4
        if (k == 0) printf "    - { id: d%d, effect: deny, kind: domain, target: admin.svc%d.example.test, actions: [http] }\n", i, i
        else if (k == 1) printf "    - { id: w%d, effect: allow, kind: wildcard, target: \"*.svc%d.example.test\", actions: [http] }\n", i, i
        else if (k == 2) printf "    - { id: u%d, effect: allow, kind: url_prefix, target: \"https://app%d.example.test/api\", actions: [http] }\n", i, i
        else printf "    - { id: c%d, effect: allow, kind: cidr, target: 10.%d.%d.0/24, actions: [http] }\n", i, int(i / 256) % 256, i % 256
      }
    }'
  } > "$file"
  echo "$file"
}

targets() { # lines rules
  local lines=$1 rules=$2 file="$work/targets-$1-$2.txt"
  [ -f "$file" ] && { echo "$file"; return; }
  awk -v n="$lines" -v r="$rules" 'BEGIN {
    srand(42)
    for (i = 0; i < n; i++) {
      s = int(rand() * r); k = i % 6
      if (k == 0) printf "www.svc%d.example.test\n", s
      else if (k == 1) printf "admin.svc%d.example.test\n", s
      else if (k == 2) printf "https://app%d.example.test/api/v1/items/%d\n", s, i
      else if (k == 3) printf "https://app%d.example.test/api -> https://admin.svc%d.example.test/\n", s, s
      else if (k == 4) printf "10.%d.%d.%d\n", int(s / 256) % 256, s % 256, i % 256
      else printf "not a target %d\n", i
    }
  }' > "$file"
  echo "$file"
}

measure() { # label scope targets
  local out
  out=$( { /usr/bin/time -f '%e %M' "$bin" shadow-mode --scope "$2" --targets "$3" --action http > /dev/null; } 2>&1 | tail -1 )
  read -r seconds kib <<< "$out"
  printf '| %s | %s | %.1f |\n' "$1" "$seconds" "$(echo "$kib / 1024" | bc -l)"
}

echo "| Caso | Tempo (s) | Pico de RSS (MiB) |"
echo "|---|---|---|"
for rules in 10 1000 10000; do
  for lines in 10000 100000 1000000; do
    [ "$rules" -eq 10000 ] && [ "$lines" -eq 1000000 ] && continue
    measure "$rules regras, $lines linhas" "$(scope "$rules")" "$(targets "$lines" "$rules")"
  done
done

# Lines without a newline: the reader must not buffer them without bound.
for mib in 64 512; do
  long="$work/long-line-$mib.txt"
  [ -f "$long" ] || head -c $((mib * 1024 * 1024)) /dev/zero | tr '\0' 'a' > "$long"
  measure "10 regras, 1 linha de $mib MiB" "$(scope 10)" "$long"
done
