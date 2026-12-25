P=research/work-items/RE-002-i3929-p01-crit-msg-encoders
run() { echo "\$ $*"; eval "$@" 2>&1 | sed "s|$TMPDIR|\$TMPDIR|g; s|$HOME|~|g"; echo; }
run rustc +1.95.0 -V
run sha256sum artifacts/node/115/hl-node
run "grep -A1 -E 'name = .(serde|serde_core|serde_derive|serde_json|rmp|rmp-serde|chrono|tikv-jemallocator).\$' $P/harness/Cargo.lock"
run "rm -rf \$TMPDIR/cm-target; CARGO_TARGET_DIR=\$TMPDIR/cm-target RUSTFLAGS='-C save-temps' CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline --locked --manifest-path $P/harness/Cargo.toml 2>&1 | tail -1"
run "(cd $P && python3 match.py --generate \$TMPDIR/cm-target/release/deps --packet . | tail -1)"
run "(cd $P && python3 match.py --packet . | tail -1)"
echo '$ # control: the same harness with serde_json::to_string (compact) instead of to_string_pretty (copy in $TMPDIR/cmc)'
run "rm -rf \$TMPDIR/cmc \$TMPDIR/cmc-target; cp -r $P/harness \$TMPDIR/cmc; sed -i 's|\.\./\.\./\.\./\.\./src/|'\$PWD'/src/|' \$TMPDIR/cmc/Cargo.toml; sed -i 's/to_string_pretty/to_string/' \$TMPDIR/cmc/src/lib.rs; grep -c to_string_pretty \$TMPDIR/cmc/src/lib.rs; CARGO_TARGET_DIR=\$TMPDIR/cmc-target RUSTFLAGS='-C save-temps' CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline --locked --manifest-path \$TMPDIR/cmc/Cargo.toml 2>&1 | tail -1"
run "(cd $P && cp census.json bodies.bin \$TMPDIR/ && python3 match.py --generate \$TMPDIR/cmc-target/release/deps --packet . | tail -1; cp \$TMPDIR/census.json \$TMPDIR/bodies.bin .)"
echo '$ # rmp_serde side (not registered): newtype serializers 0x1599dc0/0x159a170 have equal length but #115 passes *self to write_array_len 0x159f130 (718 B; ours 306 B), serialize_struct 0x1599a70 839 B (ours 118 B)'
run "python3 $P/near.py \$TMPDIR/cm-target/release/deps 0x1599dc0:931,0x159a170:931,0x1508e00:285,0x1509490:316,0x1599a70:839,0x159f130:718 | cut -c1-170"
run "python3 tools/register_census_delta.py $P"
run overlaps.py
