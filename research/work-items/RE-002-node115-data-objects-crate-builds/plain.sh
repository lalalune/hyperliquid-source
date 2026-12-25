#!/usr/bin/env bash
# plain.sh OUT MANIFEST [cargo arguments]: build one committed harness offline and leave its ThinLTO objects in OUT.
# C code is not wanted here: the C compiler of the build scripts gives empty objects, and nothing is linked.
set -eu
out=$(realpath "$1") manifest=$2
shift 2
here=$(dirname "$(realpath "$0")") dir=$(dirname "$manifest")
if ! compgen -G "$dir/src/*.rs" >/dev/null && grep -q '^\[lib\]' "$manifest"; then   # an empty library that only names its dependencies
    cp -r "$dir" "$out/src-copy" && mkdir -p "$out/src-copy/src" && touch "$out/src-copy/src/lib.rs"
    manifest=$out/src-copy/Cargo.toml
fi
printf '!<arch>\n' > "$out/libjemalloc.a"
export JEMALLOC_OVERRIDE=$out/libjemalloc.a CC_x86_64_unknown_linux_gnu=$here/cc-empty.sh CXX_x86_64_unknown_linux_gnu=$here/cc-empty.sh
export CARGO_INCREMENTAL=0 CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS="-Csave-temps -Clinker=true ${EXTRA_RUSTFLAGS:-}"
exec cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu --target-dir "$out" --manifest-path "$manifest" "$@"
