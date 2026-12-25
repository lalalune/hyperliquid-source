#!/usr/bin/env bash
set -euo pipefail
d=${1:?fresh directory below work}
[[ $d == work/* && ! -e $d ]]
mkdir -p "$d"
cp -R research/work-items/RE-006-i3921-l4-snapshot-serialize/harness "$d/"
python3 - "$d/harness/types/src/lib.rs" <<'PY'
from pathlib import Path
import sys
source = Path(sys.argv[1])
lib = source.read_text()
probe = Path('research/work-items/RE-002-node115-rmp-collection-fields/typed.rs').read_text()
order = probe[probe.index('#[derive(Default)]'):probe.index('#[repr(C)]\npub struct Risk')]
order = order.replace('#[derive(Default)]', '#[derive(Clone, Default)]')
order = order.replace('CHILD,', '"children",').replace('timestamp: u64', 'timestamp: Timestamp')
header = """    use serde::{ser::SerializeStruct, Serializer};

    #[derive(Clone, Default, Serialize)]
    pub struct Timestamp(u64);
"""
source.write_text(lib[:lib.index('    /// Order record')] + header + order + lib[lib.index('    /// Order with'):])
PY
for variant in normal key; do
    if [[ $variant == key ]]; then
        sed -i 's/serialize_field("timestamp"/serialize_field("timestamq"/' "$d/harness/types/src/lib.rs"
    fi
    CARGO_TARGET_DIR="$PWD/$d/target" cargo +1.95.0 rustc --manifest-path "$d/harness/Cargo.toml" \
        -p l4_app --offline --locked --release -j3 -- -C save-temps
    mkdir "$d/$variant"
    cp "$d/harness/types/src/lib.rs" "$d/$variant/"
    cp "$d"/target/release/deps/l4_app-*.l4_rmp_user-*.rcgu.o.rcgu.o "$d/$variant/"
done
