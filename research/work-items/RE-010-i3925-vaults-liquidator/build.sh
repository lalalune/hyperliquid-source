set -eu
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=4
for d in work/v27/{a,b,e,f}; do
mkdir "$d"
python3 - "$d" <<'PY'
from pathlib import Path
import runpy,sys,json
m=runpy.run_path('research/work-items/RE-007-node115-dex-registry-rmp-records/verify.py')
m['stage']('probe',Path(sys.argv[1]).resolve(),json.loads((m['HERE']/'specs.json').read_text())['patches'],True)
PY
if [[ "$d" == work/v27/[ef] ]]; then
    sed -i '/both::<Hip3BackstopLiquidatorParams>();/a\    api::<VaultSummaryApi>(); api::<VaultEquityEntry>(); api::<PerpDexState>(); api::<SubAccountApi>();' "$d/probe/src/main.rs"
    cat "$(dirname "$0")/records.rs" >> "$d/probe/src/main.rs"
fi
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --release --locked --offline --manifest-path "$d/probe/Cargo.toml" --target-dir "$d"
done
