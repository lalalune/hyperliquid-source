#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-012-node115-i11358-pair-b
w=work/i11358-pair-b
mkdir -p "$w"
export LC_ALL=C TMPDIR="$PWD/$w" CARGO_HOME="$PWD/$w/cargo" CARGO_TARGET_DIR="$PWD/$w/target"
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true OUT_DIR="$PWD/$w"
echo "RE-012-node115-i11358-pair-b | bash $p/check.sh"
uname -sm
git rev-parse HEAD
rustc -V
cargo -V
g++ -dumpfullversion
python3 -V
sha256sum artifacts/node/115/hl-node
python3 -B "$p/verify.py" | tee "$w/static.log"
TARGET_FIELDS=$(sed -n 's/^TARGET_FIELDS=//p' "$w/static.log")
export TARGET_FIELDS
test -n "$TARGET_FIELDS"
cmp "$w/raw.txt" "$p/raw.txt"
sed -n '/^const EVM_KV_FAMILY:/p; /^impl From<std::io::Error> for EngineError {/,/^}/p; /^fn reset_live_store(/,/^}/p' src/hl-node/src/engine.rs > "$w/repair.rs"
v=src/node115-db/vendor
s=$v/librocksdb-sys-0.11.0+8.1.1
rustlib() {
    rustc --crate-type rlib -Ccodegen-units=1 -Copt-level=1 --out-dir "$w" -L dependency="$w" -L dependency="$CARGO_TARGET_DIR/debug/deps" --crate-name "$@"
}
cargo build --jobs 1 --offline --locked --manifest-path src/node115-db/Cargo.toml
rustlib libc --edition=2021 --cfg 'feature="std"' src/net-utils/vendor/libc-0.2.191/src/lib.rs
cp "$s/bindings-x86_64-unknown-linux-gnu.rs" "$w/bindings.rs"
rustlib librocksdb_sys --extern libc="$w/liblibc.rlib" --edition=2018 "$s/src/lib.rs"
rustlib rocksdb --allow mismatched_lifetime_syntaxes --edition=2018 "$v/rocksdb-0.21.0/src/lib.rs" --extern libc="$w/liblibc.rlib" --extern librocksdb_sys="$w/liblibrocksdb_sys.rlib"
rustlib node115_rocksdb_checkpoint --edition=2024 src/node115-db/rocksdb-checkpoint/lib.rs --extern node115_db="$CARGO_TARGET_DIR/debug/libnode115_db.rlib" --extern rocksdb="$w/librocksdb.rlib"
rustlib node115_storage_key_builder --edition=2024 src/node115-storage-key-builder/lib.rs
r=src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb
sed -n '/^struct rocksdb_writeoptions_t {/,/^};/p; /^rocksdb_writeoptions_t\* rocksdb_writeoptions_create()/,/^void rocksdb_writeoptions_destroy(/p; /^void rocksdb_writeoptions_set_sync(/,/^}/p; /^void rocksdb_writeoptions_disable_WAL(/,/^}/p' "$r/db/c.cc" > "$w/options.inc"
sha256sum "$w/repair.rs" "$w/options.inc" "$w/bindings.rs" "$w/raw.txt"
sha256sum src/node115-db/{Cargo.lock,rocksdb-checkpoint/{Cargo.lock,kv.rs}} "$v/rocksdb-0.21.0/src/"{db.rs,db_options.rs,write_batch.rs} "$r/include/rocksdb/"{options.h,env.h} "$r/db/db_impl/db_impl_write.cc"
g++ -std=c++17 -O2 -DNDEBUG -I"$r/include" -I"$w" -c "$p/probe.cc" -o "$w/probe.o"
rustc --test --edition=2024 -Ccodegen-units=1 -Copt-level=1 "$p/interface.rs" \
    -L dependency="$w" -L dependency="$CARGO_TARGET_DIR/debug/deps" \
    --extern node115_db="$CARGO_TARGET_DIR/debug/libnode115_db.rlib" \
    --extern node115_rocksdb_checkpoint="$w/libnode115_rocksdb_checkpoint.rlib" \
    --extern node115_storage_key_builder="$w/libnode115_storage_key_builder.rlib" \
    --extern rocksdb="$w/librocksdb.rlib" -C link-arg="$w/probe.o" -C link-arg=-lstdc++ -o "$w/interface"
"$w/interface" --test-threads=1 --nocapture | tee "$w/tests.log"
grep -q '^test result: ok. 3 passed; 0 failed; 0 ignored;' "$w/tests.log"
test "$(grep -c '^rejected ' "$w/static.log")" = 10
printf '{"selected_fdes":%d,"prior_raw_equal":%d,"prior_raw_unequal":%d,"static_mutations_rejected":%d,"static_mutations_total":10,"rust_tests_passed":%d,"rust_tests_total":3,"new_windows":0}\n' \
    "$(grep -c ' FDE 0x' "$w/raw.txt")" "$(grep -c ' equal=True' "$w/raw.txt")" \
    "$(grep -c ' equal=False' "$w/raw.txt")" "$(grep -c '^rejected ' "$w/static.log")" \
    "$(awk '/^test result: ok/ {print $4}' "$w/tests.log")"
