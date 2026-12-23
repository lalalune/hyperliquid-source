P=research/work-items/RE-002-i3929-p01-tokio-task-core
run() { echo "\$ $*"; eval "$@" 2>&1 | sed "s|$TMPDIR|\$TMPDIR|g; s|$HOME|~|g"; echo; }
run rustc +1.95.0 -V
run sha256sum artifacts/node/115/hl-node
run "grep -A1 -E 'name = .(tokio|tikv-jemallocator|tikv-jemalloc-sys).\$' $P/harness/Cargo.lock"
run "rm -rf \$TMPDIR/tc-target; CARGO_TARGET_DIR=\$TMPDIR/tc-target RUSTFLAGS='-C save-temps' CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline --locked --manifest-path $P/harness/Cargo.toml 2>&1 | tail -1"
run "(cd $P && python3 match.py --generate \$TMPDIR/tc-target/release/deps --packet . | tail -1)"
run "(cd $P && python3 match.py --packet . | tail -1)"
echo '$ # control: the same harness with tokio features rt-multi-thread, sync and time instead of full (copy in $TMPDIR/tcc)'
run "rm -rf \$TMPDIR/tcc \$TMPDIR/tcc-target; cp -r $P/harness \$TMPDIR/tcc; sed -i 's/features = \[\"full\"\]/features = [\"rt-multi-thread\", \"sync\", \"time\"]/' \$TMPDIR/tcc/Cargo.toml \$TMPDIR/tcc/carrier/Cargo.toml; grep -h features \$TMPDIR/tcc/Cargo.toml \$TMPDIR/tcc/carrier/Cargo.toml; CARGO_TARGET_DIR=\$TMPDIR/tcc-target RUSTFLAGS='-C save-temps' CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline --manifest-path \$TMPDIR/tcc/Cargo.toml 2>&1 | tail -1"
run "(cd $P && cp census.json bodies.bin \$TMPDIR/ && python3 match.py --generate \$TMPDIR/tcc-target/release/deps --packet . | tail -1; cp \$TMPDIR/census.json \$TMPDIR/bodies.bin .)"
echo '$ # still unmatched: raw::dealloc pair 0x15e3f00/0x15e55f0 (339 B; this build has 372 B bodies)'
run "python3 $P/near.py \$TMPDIR/tc-target/release/deps 0x15e3f00:339,0x15e55f0:339 | cut -c1-160"
run "python3 tools/register_census_delta.py $P"
run overlaps.py
