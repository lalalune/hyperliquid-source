#!/bin/bash
# Reuse the locked visitor probe, applying the lookup change in scratch only.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=work/number-${1:?supply an unused output suffix}
mkdir "$out"
export LOOKUP_PATCH="$here/lookup.patch"
sed '/^deps=/i patch --batch -d "$out/archive-block" -p0 <"$LOOKUP_PATCH"' \
  research/work-items/RE-009-i3910-archive-tx-placement/visitor.sh >"$out/probe.sh"
bash "$out/probe.sh" "$out/run"
