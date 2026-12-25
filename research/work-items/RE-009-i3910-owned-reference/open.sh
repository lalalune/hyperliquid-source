set -euo pipefail
out=$(realpath -m "$1")
n=$2
shift 2
python3 -B open.py "$REPO" "$out" "$@"
d=$PWD/core/release/deps
flags=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units="$n" -L "dependency=$out" -L "dependency=$d" -L "native=$PWD/native")
if [[ " $* " == *" unchecked "* ]]; then flags+=(-Coverflow-checks=no); fi
for option in "$@"; do
    case "$option" in
      walk*) flags+=("-Cllvm-args=-dse-memoryssa-walklimit=${option#walk}");;
      nodse) flags+=("-Cllvm-args=-dse-memoryssa-walklimit=0");;
      cold*) flags+=("-Cllvm-args=-inline-cold-callsite-threshold=${option#cold}");;
    esac
done
if [[ -n "${OPEN_DEPS:-}" ]]; then
    # Optional forced-inlining negative control, in an isolated build only.
    r=$(realpath "$OPEN_DEPS")
    flags+=(-L "dependency=$r" --extern "rocksdb=$r/librocksdb.rlib" --extern "core_cache=$r/libcore_cache.rlib")
    names=(node115_db hub_ownership tikv_jemallocator librocksdb_sys)
else
    names=(node115_db core_cache hub_ownership tikv_jemallocator rocksdb librocksdb_sys)
fi
for name in "${names[@]}"; do
    flags+=(--extern "$name=$(echo "$d"/lib"$name"-*.rlib)")
done
for loc in "$PWD"/core/release/build/*/out "$PWD"/deps/release/build/tikv-jemalloc-sys-*/out/build/lib; do
    flags+=(-L "native=$loc")
done
cd "$out"
if [[ " $* " == *" home "* ]]; then
   rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -L "dependency=$d" --extern "global_constants=$(echo "$d"/libglobal_constants-*.rlib)" --crate-name storage_guards --crate-type rlib -Clinker-plugin-lto "$REPO"/research/work-items/RE-009-node115-db-shard-guards/home.rs
   flags+=(--extern storage_guards=libstorage_guards.rlib)
fi
rustc +1.95.0 "${flags[@]}" --crate-name core_open -Clto=thin -Csave-temps -Clink-arg=-Wl,--emit-relocs -Clink-arg=-Wl,--unresolved-symbols=ignore-all probe.rs
nm -S --defined-only core_open | grep -E '9OwnedHome(4open|5check)|check_db_home_core' | cut -c1-130
