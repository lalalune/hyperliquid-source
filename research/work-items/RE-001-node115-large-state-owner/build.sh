set -eu
p=research/work-items/RE-002-node115-perpdex-owner-drop
out=$1
mkdir -p "$out"
sed 's/Outer<F13g, Gs>/Outer<F13, Gs>/g;s/N115_KEEP_3007980/N115_KEEP_LARGE/g' "$p/probe/main.rs" >"$out/main.rs"
flags=(--edition=2021 -C opt-level=3 -C overflow-checks=yes -C symbol-mangling-version=v0 --cap-lints allow)
rustc +1.95.0 "${flags[@]}" --crate-type=rlib --crate-name=dep -C codegen-units=1 -o "$out/libdep.rlib" "$p/probe/dep.rs"
rustc +1.95.0 "${flags[@]}" --crate-type=bin --crate-name=app -C codegen-units=16 -C lto=thin -C save-temps \
    -C link-arg=-Wl,--unresolved-symbols=ignore-all --extern dep="$out/libdep.rlib" -o "$out/app" "$out/main.rs"
