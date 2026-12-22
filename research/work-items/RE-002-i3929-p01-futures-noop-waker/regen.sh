P=research/work-items/RE-002-i3929-p01-futures-noop-waker
run() { echo "\$ $*"; eval "$@" 2>&1 | sed "s|$TMPDIR|\$TMPDIR|g; s|$HOME|~|g"; echo; }
run rustc +1.95.0 -V
run sha256sum artifacts/node/115/hl-node
run "grep -A1 -E 'name = .(futures-util|futures-task|futures-core|tikv-jemallocator).\$' $P/harness/Cargo.lock"
run "rm -rf \$TMPDIR/nw-target; CARGO_TARGET_DIR=\$TMPDIR/nw-target RUSTFLAGS='-C save-temps' CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline --locked --manifest-path $P/harness/Cargo.toml 2>&1 | tail -1"
run "(cd $P && python3 match.py --generate \$TMPDIR/nw-target/release/deps --packet . | tail -1)"
run "(cd $P && python3 match.py --packet . | tail -1)"
echo '$ # our object: the vtable named by the compiled noop_clone (R_X86_64_64 slots noop_clone, noop, noop, noop)'
run "for f in \$TMPDIR/nw-target/release/deps/noopw-*.rcgu.o; do readelf -rW \$f | grep -A5 rela.data.rel.ro..Lanon | grep -o 'futures_task[^ ]*'; done"
run "python3 $P/vtables.py"
run "python3 tools/register_census_delta.py $P"
run overlaps.py
