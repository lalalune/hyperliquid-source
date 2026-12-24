P=research/work-items/RE-002-i3929-p01-crit-msg-ignore-check
run() { echo "\$ $*"; eval "$@" 2>&1 | sed "s|$TMPDIR|\$TMPDIR|g; s|$HOME|~|g"; echo; }
run rustc +1.95.0 -V
run "grep -n codegen-units $P/harness/Cargo.toml; grep -c 'fn filler' $P/harness/src/lib.rs"
run sha256sum artifacts/node/115/hl-node
run "grep -A1 -E 'name = .(serde|serde_core|serde_derive|serde_json|rmp|rmp-serde|chrono|tikv-jemallocator).\$' $P/harness/Cargo.lock"
run "rm -rf \$TMPDIR/ic-target; CARGO_TARGET_DIR=\$TMPDIR/ic-target RUSTFLAGS='-C save-temps' CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline --locked --manifest-path $P/harness/Cargo.toml 2>&1 | tail -1"
run "(cd $P && python3 match.py --generate \$TMPDIR/ic-target/release/deps --packet . | tail -1)"
run "(cd $P && python3 match.py --packet . | tail -1)"
echo '$ # nearest compiled bodies for the target (near.py)'
run "python3 $P/near.py \$TMPDIR/ic-target/release/deps 0x1507f10:3047 | cut -c1-170"
run "python3 tools/register_census_delta.py $P"
run overlaps.py
run "rm -rf \$TMPDIR/ic-target"
