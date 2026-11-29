#!/usr/bin/env bash
# Convert every rule to KQL and ES|QL, one query file per rule_id:
#   out/kql/<rule_id>.kql    kusto + microsoft_xdr   (Defender XDR / Sentinel)
#   out/esql/<rule_id>.esql  esql  + ecs_windows     (Elastic, ECS)
#
# Converts per rule with -o, because `-od` drops the table prefix
# ("DeviceProcessEvents | where ...") and leaves only the where-clause.
# --disable-pipeline-check: sigma-cli 3.1.0 has no pipeline declared for esql;
# ecs_windows is the correct ECS mapping but declares only the other ES backends.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

rm -rf out/kql out/esql
mkdir -p out/kql out/esql
fail=0
while IFS= read -r rule; do
  id="$(basename "$rule" .yml)"
  sigma convert -t kusto -p microsoft_xdr --fail-unsupported \
    -o "out/kql/${id}.kql" "$rule" >/dev/null \
    || { echo "::error file=${rule}::KQL conversion failed for ${id}"; fail=1; }
  sigma convert -t esql -p ecs_windows --disable-pipeline-check --fail-unsupported \
    -o "out/esql/${id}.esql" "$rule" >/dev/null \
    || { echo "::error file=${rule}::ES|QL conversion failed for ${id}"; fail=1; }
  echo "converted ${id}"
done < <(find rules -name '*.yml' | sort)
exit "$fail"
