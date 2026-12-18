#!/usr/bin/env bash
set -euo pipefail
h=research/work-items/RE-001-node115-foundation-seqmap-json-visitors/harness
out=work/l1-fee-date
mkdir -p "$out"
for run in first second; do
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
    python3 - "$root/harness/l/src/exch.rs" <<'EOF'
import sys
from pathlib import Path
source = Path('research/work-items/RE-004-node115-fee-state-visitors/harness/l/src/exch.rs')
dest = Path(sys.argv[1])
text = dest.read_text()
for marker in ('pub struct FeeRateMap {','impl From<FeeRateMapSerde> for FeeRateMap','pub struct FeeTrial {','pub struct UserFeeState {'):
    new, = [line for line in source.read_text().splitlines() if marker in line]
    old, = [line for line in text.splitlines() if marker in line]
    text = text.replace(old,new)
dest.write_text(text)
EOF
    cd "$root/harness"
    sed -i 's|../../RE-001-node115-alt-indexmap|../../../../research/work-items/RE-001-node115-alt-indexmap|;s|../../../../src/node115-risk-spot-hold-reserve/vendor/indexmap-2.7.1|../indexmap|' Cargo.toml
    sed -i 's/=2.7.1/=2.10.0/' l/Cargo.toml
    echo 'chrono = { path = "../../../../../src/node115-base/vendor/chrono-0.4.38", default-features = false, features = ["std", "serde"] }' >>l/Cargo.toml
    sed -i 's/pub struct Date(pub std::num::NonZeroI32);/pub struct Date(pub chrono::NaiveDate);/' l/src/exch.rs
    cargo +1.95.0 update --offline -p indexmap --precise 2.10.0
    cd - >/dev/null
    diff -u "$h/Cargo.lock" "$root/harness/Cargo.lock" || test $? -eq 1
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_INCREMENTAL=0 \
      RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' \
      cargo +1.95.0 rustc --config "profile.release.package.alt_state_decode.codegen-units=5" -j4 -p seqmap_json_visitors --bin seqmap_json_visitors \
        --manifest-path "$root/harness/Cargo.toml" --offline --locked --release --target-dir "$root" -- -Clinker=true
    echo "$root" > "$out/$run.path"
done
