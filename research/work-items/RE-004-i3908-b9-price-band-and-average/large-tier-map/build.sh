#!/bin/bash
set -euo pipefail
q=$(dirname "$0")
p=$(dirname "$q")
z=work/i3908/largemap
mkdir -p "$z"
(cd "$p/tier-consumer" && sha256sum --quiet -c MANIFEST.sha256)
# Keep both locked build trees isolated from other consumer experiments.
sed -e "s|^q=.*|q=$p/tier-consumer|" -e 's|work/i3908/consumer|work/i3908/largemap|g' \
    -e '/^python3 -B/i sed -i "s|work/i3908/consumer|work/i3908/largemap|g" "$z/check.py"' \
    "$p/tier-consumer/build.sh" > "$z/run.sh"
bash "$z/run.sh" >"$z/prior.log"
grep -E '^(rustc |host:|commit-hash|LLVM version|tree |test result:|[12] .*initializer comparison)' "$z/prior.log"
python3 -B "$q/check.py"
