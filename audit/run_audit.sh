#!/usr/bin/env bash
set -euo pipefail
OUT="${1:?usage: run_audit.sh before|after}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DST="$ROOT/reports/$OUT"
RULES=/opt/semgrep-rules
REQ="$ROOT/target/app/requirements.txt"
for t in bandit semgrep pip-audit cyclonedx-py gitleaks git; do
  command -v "$t" >/dev/null || { echo "не знайдено інструмент: $t" >&2; exit 1; }
done
mkdir -p "$DST"
rm -f "$DST"/*.json "$DST"/*.txt

{
  echo "bandit $(bandit --version | head -1 | awk '{print $2}')"
  echo "semgrep $(semgrep --version)"
  echo "semgrep-rules $(git -C "$RULES" rev-parse HEAD)"
  echo "pip-audit $(pip-audit --version | awk '{print $2}')"
  echo "cyclonedx-py $(cyclonedx-py --version)"
  echo "gitleaks $(gitleaks version)"
} > "$DST/versions.txt"

bandit -r "$ROOT/target" -q -f json -o "$DST/bandit.json" || true
bandit -r "$ROOT/target" -q -f txt -o "$DST/bandit.txt" || true
semgrep scan --metrics=off --disable-version-check -q \
  --config "$RULES/python" --config "$RULES/dockerfile" --config "$RULES/html" --config "$RULES/generic/secrets" \
  --config "$ROOT/audit/rules" \
  --json -o "$DST/semgrep.json" "$ROOT/target"
pip-audit -r "$REQ" --no-deps --disable-pip -f json -o "$DST/pip-audit.json" || true
cyclonedx-py requirements "$REQ" -o "$DST/sbom.json"
gitleaks dir "$ROOT/target" --no-banner --exit-code 0 -f json -r "$DST/gitleaks.json"

python3 "$ROOT/audit/summary.py" "$DST"
