P=research/work-items/RE-002-i3929-p01-tokio-dealloc-cleanup
run() { echo "\$ $*"; eval "$@" 2>&1 | sed "s|$TMPDIR|\$TMPDIR|g; s|$HOME|~|g"; echo; }
run rustc +1.95.0 -V
run sha256sum artifacts/node/115/hl-node
run "grep -A1 -E 'name = .(tokio|tikv-jemallocator|tikv-jemalloc-sys).\$' $P/harness/Cargo.lock"
run "tail -2 $P/harness/Cargo.toml"
run "rm -rf \$TMPDIR/td-target; CARGO_TARGET_DIR=\$TMPDIR/td-target RUSTFLAGS='-C save-temps' CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline --locked --manifest-path $P/harness/Cargo.toml 2>&1 | tail -1"
run "(cd $P && python3 match.py --generate \$TMPDIR/td-target/release/deps --packet . | tail -5)"
run "(cd $P && python3 match.py --packet . | tail -1)"
echo '$ # negative: the probe crate at 3, 5, 6 and 16 codegen units, raw::dealloc sizes in hex; #115 has 0x153 = 339 twice'
for n in 3 5 6 16; do
run "rm -rf \$TMPDIR/tdn; cp -r $P/harness \$TMPDIR/tdn; sed -i '\$s/codegen-units = 4/codegen-units = $n/' \$TMPDIR/tdn/Cargo.toml; rm -f \$TMPDIR/td-target/release/deps/probe-*; CARGO_TARGET_DIR=\$TMPDIR/td-target RUSTFLAGS='-C save-temps' CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline --manifest-path \$TMPDIR/tdn/Cargo.toml >/dev/null 2>&1; tail -1 \$TMPDIR/tdn/Cargo.toml; for f in \$TMPDIR/td-target/release/deps/probe-*.probe.*rcgu.o; do nm -S \$f | grep ' T .*raw7dealloc' | cut -d' ' -f2; done | sort | uniq -c"
done
echo '$ # negative: harness without the never-inlined panic_payload helper over JoinError, 4 codegen units'
run "rm -rf \$TMPDIR/tdn; cp -r $P/harness \$TMPDIR/tdn; sed -i '/panic_payload/d' \$TMPDIR/tdn/src/main.rs; grep -c panic_payload \$TMPDIR/tdn/src/main.rs; rm -f \$TMPDIR/td-target/release/deps/probe-*; CARGO_TARGET_DIR=\$TMPDIR/td-target RUSTFLAGS='-C save-temps' CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline --manifest-path \$TMPDIR/tdn/Cargo.toml >/dev/null 2>&1; for f in \$TMPDIR/td-target/release/deps/probe-*.probe.*rcgu.o; do nm -S \$f | grep ' T .*raw7dealloc' | cut -d' ' -f2; done | sort | uniq -c"
run "rm -rf \$TMPDIR/tdn \$TMPDIR/td-target"
