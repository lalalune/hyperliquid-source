#!/bin/sh
# RE-007-node115-main-oi-state-fields: static checks, base / red / fixed Rust
# runs, then a compile probe of the exchange tests' Main literals. Run from the
# repository root. Only independently built Rust runs.
set -eu
base=7453b0b39b790a052f7769609325b919c98ba6fa
packet=research/work-items/RE-007-node115-main-oi-state-fields
sha256sum artifacts/node/115/hl-node
python3 "$packet/verify.py" --target artifacts/node/115/hl-node
if python3 "$packet/verify.py" --target "$packet/replay.sh"; then
    echo 'digest control not detected'; exit 1
fi
# Shared roles (array header, key/end stages, uint writer, asset_to_oi_cap entry).
python3 research/work-items/RE-007-node115-hip3-oi-cap-pairs/verify.py \
    --target artifacts/node/115/hl-node | tail -2
mkdir -p work
tmp=$(mktemp -d work/main-oi-state.XXXXXX)
mkdir "$tmp/base"
git archive "$base" src/dex-registry src/node115-date-time-display \
    src/node115-hip3-disabled-record src/node115-hip3-disabled-state-codec \
    | tar xf - -C "$tmp/base"
cp -r "$tmp/base" "$tmp/red"
cp src/dex-registry/tests/integration.rs "$tmp/red/src/dex-registry/tests/"
cp -r "$tmp/red" "$tmp/fixed"
cp src/dex-registry/src/lib.rs src/dex-registry/src/schema.rs "$tmp/fixed/src/dex-registry/src/"
export CARGO_TERM_COLOR=never CARGO_BUILD_JOBS=4 RUST_TEST_THREADS=1
cargo --version
for dir in base red fixed; do
    echo "== $dir"
    if (cd "$tmp/$dir" && CARGO_TARGET_DIR=../target-$dir cargo test --offline \
            --locked -q --manifest-path src/dex-registry/Cargo.toml 2>&1); then
        echo "$dir: cargo test passed"
    else
        echo "$dir: cargo test FAILED"
    fi
done
# src/exchange needs crates missing from the offline registry, so its tests are
# not built here. Its six `DexMetadata::Main` literals are compiled against the
# fixed types instead: the current literals must build, the base ones must not.
for side in current base; do
    probe="$tmp/probe-$side"
    mkdir -p "$probe/src"
    printf '[package]\nname = "probe"\nversion = "0.0.0"\nedition = "2021"\n\n[dependencies]\ndex-registry = { path = "../fixed/src/dex-registry" }\n\n[workspace]\n' \
        > "$probe/Cargo.toml"
    python3 - "$side" "$base" > "$probe/src/lib.rs" <<'EOF'
import re, subprocess, sys
side, base = sys.argv[1:3]
out = ['use dex_registry::schema::DexMetadata;', 'pub fn literals() -> Vec<DexMetadata> {', '    vec![']
n = 0
for name in ('integration', 'trading', 'funding', 'margin_acceptance', 'placement', 'stake_gate'):
    path = f'src/exchange/tests/{name}.rs'
    text = (open(path).read() if side == 'current' else
            subprocess.run(['git', 'show', f'{base}:{path}'], capture_output=True, text=True, check=True).stdout)
    for m in re.finditer(r'DexMetadata::Main \{[^}]*\}', text):
        out.append('        ' + m.group(0) + ',')
        n += 1
print('\n'.join(out + ['    ]', '}']))
print(f'{side}: {n} Main literals from src/exchange/tests', file=sys.stderr)
EOF
    if (cd "$probe" && CARGO_TARGET_DIR=../target-probe cargo build --offline -q \
            > "../probe-$side.log" 2>&1); then
        echo "$side literals: build passed"
    else
        grep -E '^error' "$tmp/probe-$side.log" | sort | uniq -c
        echo "$side literals: build FAILED"
    fi
done
