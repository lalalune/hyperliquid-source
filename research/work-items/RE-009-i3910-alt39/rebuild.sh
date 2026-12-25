#!/usr/bin/env bash
# Rebuild the source inputs under a fresh work/ directory. This does not run hl-node.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
previous=research/work-items/RE-009-i3910-decode-reference
mkdir -p work
stage=$(mktemp -d work/alt39.XXXXXXXX)
echo "fresh source stage $stage"
mkdir "$stage/probe"
cp "$previous"/{Cargo.toml,Cargo.lock,admission.rs,driver.rs,probe.rs,tags.rs} "$stage/probe/"
(
    cd "$stage/probe"
    patch -p1 < "$here/typed.patch"
    sha256sum -c "$here/typed.sha256"
)
if [[ "${1:---source-only}" == --source-only ]]; then
    exit 0
fi
(
    export CARGO_TARGET_DIR="$PWD/$stage/target" CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
    export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
    export RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0 -Cllvm-args=-threads=1 -Clink-arg=-Wl,--emit-relocs"
    for dir in src/node115-db/vendor/serde{,_core}-1.0.228 src/node-runtime/vendor/rmp-serde-1.3.0; do
        v=${dir##*/}
        RUSTFLAGS+=" --remap-path-prefix=$PWD/$dir=/home/ubuntu/hl/code_Mainnet/z_vendor/${v%-*}"
    done
    cargo +1.95.0 build --manifest-path "$stage/probe/Cargo.toml" --release --locked --offline \
        -j1 --target x86_64-unknown-linux-gnu
)
deps="$stage/target/x86_64-unknown-linux-gnu/release/deps"
case "$1" in
    --full)
        bash research/work-items/RE-009-i3910-journal-more/build.sh "$stage/journal"
        decode="$stage/journal/decode"
        ;;
    *)  decode=$1 ;;
esac
python3 -B "$here/extract.py" "$deps" "$decode" "$stage/objects.json" "$stage/system.json"
bash "$here/contracts.sh" "$stage/target" "$deps"/libnode115_archive_block-*.rlib "$stage/contracts"
# The package paths and crate hashes may vary with workspace location.
# Require identical compiler bodies, relocation triples and frame records.
python3 -B - "$here" "$stage" <<'PY'
import json, sys
from pathlib import Path
for name in ['objects.json','system.json']:
    original,rebuild = [json.loads((Path(p)/name).read_bytes()) for p in sys.argv[1:]]
    groups = ['archive','stored'] if name=='objects.json' else [None]
    for group in groups:
        a,b = [(v[group] if group else v)['roots'] for v in [original,rebuild]]
        if set(a)!=set(b):
            raise ValueError(('roots',name,group))
        for label,r in a.items():
            s = b[label]
            if r['raw']!=s['raw'] or r['object_frame']!=s['object_frame'] or (
                    [x[:3] for x in r['relocations']] != [x[:3] for x in s['relocations']]):
                raise ValueError(('section',name,group,label))
            print('PASS',name,group,label,len(bytes.fromhex(r['raw'])))
    print('complete extract equal',name,original==rebuild)
PY

src=src/node115-db/archive-block
bash "$here/layout.sh" "$src" "$stage/target" "$stage/variants"
python3 -B "$here/layout-extract.py" "$stage/variants" "$stage/layout.json"
bash "$here/layout-tests.sh" "$src" "$stage/target" "$stage/results"
python3 -B - "$here" "$stage" <<'PYTHON'
import json, sys
from pathlib import Path
a,b = [json.loads((Path(p)/'layout.json').read_bytes()) for p in sys.argv[1:]]
for variant in ['original','retained']:
    x,y = [v[variant]['roots']['drop'] for v in (a,b)]
    if any(x[k]!=y[k] for k in ('raw','object_frame','relocations')):
        raise ValueError(variant)
    print('PASS',variant,len(bytes.fromhex(x['raw'])))
PYTHON
