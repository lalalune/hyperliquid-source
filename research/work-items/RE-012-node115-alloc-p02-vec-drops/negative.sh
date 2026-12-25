set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?usage: negative.sh OUTPUT_DIRECTORY}")
for flags in "" "-C llvm-args=-inline-threshold=100" "-C llvm-args=-import-instr-limit=50"; do
    rm -rf "$out/n"; mkdir -p "$out/n"
    rustc +1.95.0 --edition=2021 --crate-type=bin --crate-name=app -C opt-level=3 -C overflow-checks=yes -C codegen-units=16 $flags         -C lto=thin -C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all --cap-lints allow -o "$out/n/app" "$packet/probe/main.rs"
    echo "flags: ${flags:-default}"
    python3 -B "$packet/tools/sizes.py" "$out"/n/app.app.*rcgu.o | grep -E "Vec<T,A> as core::ops::drop::Drop>::drop|dying_next|drop_in_place<app::m::E" | sort -n
done
rm -rf "$out/n"
