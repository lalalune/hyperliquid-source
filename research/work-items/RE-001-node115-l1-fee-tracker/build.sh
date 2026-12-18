#!/usr/bin/env bash
set -euo pipefail
h=research/work-items/RE-001-node115-foundation-seqmap-json-visitors/harness
model=${1:?expected tracker, rates, named16 or split}
case "$model" in
    tracker|rates) runs="first second" ;;
    named16|split) runs=first ;;
    *) exit 2 ;;
esac
out=work/l1-fee-$model
mkdir -p "$out"
for run in $runs; do
    root=$(mktemp -d "$out/$run.XXXXXX")
    cp -r "$h" "$root/harness"
    cp -r src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0 "$root/indexmap"
    python3 - "$root/indexmap/src/map.rs" <<'EOF'
import sys
from pathlib import Path
p=Path(sys.argv[1])
text=p.read_text()
start=text.index('    pub(crate) fn hash<Q:')
body=text.index('        let mut h =', start)
end=text.index('    }',body)
text=text[:start]+text[start:body]+'''
        fn digest<S: BuildHasher,Q: ?Sized + Hash>(state: &S, key: &Q) -> HashValue {
            let mut h = state.build_hasher();
            key.hash(&mut h);
            HashValue(h.finish() as usize)
        }
        digest(&self.hash_builder,key)
'''+text[end:]
p.write_text(text)
EOF
    python3 - "$root/harness/l/src/exch.rs" "$model" <<'EOF'
import sys
from pathlib import Path
source = Path('research/work-items/RE-004-node115-fee-state-visitors/harness/l/src/exch.rs')
dest = Path(sys.argv[1])
text = dest.read_text()
model = sys.argv[2]
markers = ['pub struct FeeTrial {','pub struct UserFeeState {']
if model in ('split','rates'):
    markers.extend(['pub struct FeeRateMap {','impl From<FeeRateMapSerde> for FeeRateMap'])
for marker in markers:
    new, = [line for line in source.read_text().splitlines() if marker in line]
    old, = [line for line in text.splitlines() if marker in line]
    text = text.replace(old,new)
if model in ('named16','tracker'):
    text = text.replace('#[derive(De)] #[serde(from = "FeeRateMapSerde")]', '#[derive(De, Default)] #[serde(from = "FeeRateMapSerde")]')
if model == 'rates':
    text = text.replace('#[derive(De, Default)] #[serde(from = "FeeRateMapSerde")]', '#[derive(De)] #[serde(from = "FeeRateMapSerde")]')
    text += '\nimpl Default for FeeRateMap { fn default() -> Self { Self { rates: [0.0; 4] } } }\n'
if model in ('split','rates'):
    text = text.replace("FeeRateMap { rates: x.0 }","let [a,b,c,d] = x.0; FeeRateMap { rates: [a,b,c,d] }")
dest.write_text(text)
EOF
    cd "$root/harness"
    sed -i 's|../../RE-001-node115-alt-indexmap|../../../../research/work-items/RE-001-node115-alt-indexmap|;s|../../../../src/node115-risk-spot-hold-reserve/vendor/indexmap-2.7.1|../indexmap|' Cargo.toml
    sed -i 's/=2.7.1/=2.10.0/' l/Cargo.toml
    echo 'chrono = { path = "../../../../../src/node115-base/vendor/chrono-0.4.38", default-features = false, features = ["std", "serde"] }' >>l/Cargo.toml
    sed -i 's/pub struct Date(pub std::num::NonZeroI32);/pub struct Date(pub chrono::NaiveDate);/' l/src/exch.rs
    if [ "$model" = tracker ] || [ "$model" = rates ]; then
        sed -i '/^signed_qty!(NtliPriv, Ntli);/a signed_qty!(UsdcNtliPriv, UsdcNtli);' l/src/lib.rs
        sed -i 's/total_fees_collected: Ntli/total_fees_collected: UsdcNtli/;s/total_spot_fees_collected: Ntl/total_spot_fees_collected: UsdcNtl/' l/src/trackers.rs
    fi
    cargo +1.95.0 update --offline -p indexmap --precise 2.10.0
    cd - >/dev/null
    diff -u "$h/Cargo.lock" "$root/harness/Cargo.lock" || test $? -eq 1
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_INCREMENTAL=0 \
      RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' \
      cargo +1.95.0 rustc --config "profile.release.package.alt_state_decode.codegen-units=16" -j4 -p seqmap_json_visitors --bin seqmap_json_visitors \
        --manifest-path "$root/harness/Cargo.toml" --offline --locked --release --target-dir "$root" -- -Clinker=true
    echo "$root" > "$out/$run.path"
done
