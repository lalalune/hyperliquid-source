P=research/work-items/RE-002-i3929-p01-crit-msg-rmp-encoders
run() { echo "\$ $*"; eval "$@" 2>&1 | sed "s|$TMPDIR|\$TMPDIR|g; s|$HOME|~|g"; echo; }
run rustc +1.95.0 -V
run "grep -n codegen-units $P/harness/Cargo.toml; grep -c 'fn filler' $P/harness/src/lib.rs"
run sha256sum artifacts/node/115/hl-node
run "grep -A1 -E 'name = .(serde|serde_core|serde_derive|serde_json|rmp|rmp-serde|chrono|tikv-jemallocator).\$' $P/harness/Cargo.lock"
run "rm -rf \$TMPDIR/cr2-target; CARGO_TARGET_DIR=\$TMPDIR/cr2-target RUSTFLAGS='-C save-temps' CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline --locked --manifest-path $P/harness/Cargo.toml 2>&1 | tail -1"
run "(cd $P && python3 match.py --generate \$TMPDIR/cr2-target/release/deps --packet . | tail -1)"
run "(cd $P && python3 match.py --packet . | tail -1)"
echo '$ # control: the same harness without the pad module (copy in $TMPDIR/cr2c)'
run "rm -rf \$TMPDIR/cr2c \$TMPDIR/cr2c-target; cp -r $P/harness \$TMPDIR/cr2c; sed -i 's|\.\./\.\./\.\./\.\./src/|'\$PWD'/src/|' \$TMPDIR/cr2c/Cargo.toml; sed -i '/^pub mod pad/,\$d' \$TMPDIR/cr2c/src/lib.rs; grep -c 'fn filler' \$TMPDIR/cr2c/src/lib.rs; CARGO_TARGET_DIR=\$TMPDIR/cr2c-target RUSTFLAGS='-C save-temps' CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline --locked --manifest-path \$TMPDIR/cr2c/Cargo.toml 2>&1 | tail -1"
run "(cd $P && cp census.json bodies.bin \$TMPDIR/ && python3 match.py --generate \$TMPDIR/cr2c-target/release/deps --packet . | tail -1; cp \$TMPDIR/census.json \$TMPDIR/bodies.bin .)"
echo '$ # near misses (not registered): newtype serializers, owned-Vec element serializers, rmp write_array_len'
run "python3 $P/near.py \$TMPDIR/cr2-target/release/deps 0x1599dc0:931,0x159a170:931,0x1508e00:285,0x1509490:316,0x1508f20:544,0x15095d0:592,0x1599a70:839,0x1599750:797,0x159f130:718 | cut -c1-170"
run "python3 tools/register_census_delta.py $P"
run overlaps.py
