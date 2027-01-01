set -eu
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || { [ "$#" -eq 2 ] && [ "$2" != --shift ]; }; then
    echo "usage: $0 <arg1> [--shift]" >&2
    exit 2
fi
out=$1
here=$(dirname "$0")
p=research/work-items/RE-002-node115-perpdex-owner-drop/probe
mkdir -p "$out"
cat "$p/main.rs" "$here/capture.rs" >"$out/test.rs"
cat "$p/dep.rs" "$here/add.rs" >"$out/dep.rs"
if [ "${2:-}" = --shift ]; then
    sed -i 's/struct Shared(Arc<Config>, Mode)/struct Shared(Mode, Arc<Config>)/' "$out/test.rs"
fi
flags=(--edition=2021 -C opt-level=3 -C overflow-checks=yes -C symbol-mangling-version=v0 --cap-lints allow)
rustc +1.95.0 "${flags[@]}" --crate-type=rlib --crate-name=dep -C codegen-units=1 \
    -o "$out/libdep.rlib" "$out/dep.rs"
rustc +1.95.0 "${flags[@]}" --crate-type=bin --crate-name=app -C codegen-units=16 \
    -C lto=thin -C save-temps -Clinker=true --extern dep="$out/libdep.rlib" -o "$out/app" "$out/test.rs"
