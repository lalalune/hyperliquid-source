#!/usr/bin/env bash
# Negative control, from the repository root. Builds the packet with variant 38 declared in display order
# (Broadcaster, TxHash) instead of (TxHash, Broadcaster) and runs the same comparison. Never runs binaries.
set -eu
p=research/work-items/RE-008-i3911-consensus-error-display
c=work/ced-control
rm -rf "$c/src" && mkdir -p "$c"
cp "$p/Cargo.toml" "$p/Cargo.lock" "$c/" && cp -r "$p/src" "$c/"
sed -i 's|\.\./\.\./\.\./src/|../../src/|' "$c/Cargo.toml"
sed -i 's|broadcaster: {1:?} {0:?}")\]|broadcaster: {0:?} {1:?}")]|; s|V38(TxHash, Broadcaster)|V38(Broadcaster, TxHash)|' "$c/src/lib.rs"
grep -n -B1 'V38(' "$c/src/lib.rs"
CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$PWD/$c/target" cargo +1.95.0 rustc --bin consensus-error-display \
    --release --offline --locked --manifest-path "$c/Cargo.toml" -- -C link-arg=-Wl,--emit-relocs
python3 - "$p" "$c" <<'EOF'
import runpy, sys
g = runpy.run_path(sys.argv[1] + '/check.py', run_name='control')
try:
    g['compare'](g['Image']('artifacts/node/115/hl-node'), sys.argv[2] + '/target/release/consensus-error-display')
    print('control: accepted (unexpected)')
except SystemExit as e:
    print('control: rejected as expected:', e)
EOF
