#!/usr/bin/env bash
set -eu
d=work/fees-parent-inline/day
mkdir -p "$d/harness" "$d/rmp" "$d/rmp-serde"
cp -r research/work-items/RE-004-node115-token-info-writers/harness/. "$d/harness/"
cp -r src/node115-db/vendor/rmp-0.8.14/. "$d/rmp/"
cp -r src/node-runtime/vendor/rmp-serde-1.3.0/. "$d/rmp-serde/"
sed -i 's@../../../../src/node115-db/vendor/rmp-0.8.14@../rmp@;s@../../../../src/node-runtime/vendor/rmp-serde-1.3.0@../rmp-serde@;s@../../RE-001-node115-alt-indexmap@../../../../research/work-items/RE-001-node115-alt-indexmap@' "$d/harness/Cargo.toml"
sed -i '/^pub fn write_f64/i#[inline]' "$d/rmp/src/encode/dec.rs"
sed '/^#\[global_allocator\]/,+1d;s/^fn main()/pub fn run()/' \
    research/work-items/RE-004-node115-fee-day-rates-parent-rmp/harness/src/main.rs >"$d/harness/l/src/lib.rs"
printf '%s\n' '#[global_allocator]' 'static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;' 'fn main() { token_info::run(); }' >"$d/harness/b/src/main.rs"
for copy in a b; do
    RUSTFLAGS='-C save-temps' cargo +1.95.0 rustc --manifest-path "$d/harness/b/Cargo.toml" \
        --target-dir "$d/$copy" --offline --locked --release -j2 -- -Cllvm-args=-import-instr-limit=100
done
# Isolate the call binding control in the scratch dependency.
sed -i '/fn serialize_f64(self, v:/i\    #[inline(never)]' "$d/rmp-serde/src/encode.rs"
RUSTFLAGS='-C save-temps' cargo +1.95.0 rustc --manifest-path "$d/harness/b/Cargo.toml" \
    --target-dir "$d/control" --offline --locked --release -j2 -- -Cllvm-args=-import-instr-limit=100
cp src/node-runtime/vendor/rmp-serde-1.3.0/src/encode.rs "$d/rmp-serde/src/encode.rs"
