#!/usr/bin/env bash
# From the repository root, use a fresh run name and the existing offline cache.
set -euo pipefail
here=$(dirname "$0")
name=$1
[[ "$name" =~ ^[a-z0-9-]+$ ]]
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
export RUSTUP_TOOLCHAIN=1.95.0
mkdir -p work
uname -sm
rustc +1.95.0 -Vv
cargo +1.95.0 -V
ar --version | head -1
for pkg in account-visitor contract-decoder contract-encoder journal-frames account-journal; do
    packet=research/work-items/RE-009-i3910-$pkg
    (cd "$packet" && sha256sum -c MANIFEST.sha256 >/dev/null)
    stem=work/$name-$pkg
    echo "$pkg"
    test ! -e "$stem"
    # Preserve the compiled sources, flags, $0 and dependency locks.
    bash -c "$(sed -E 's/-j[45]/-j1/g' "$packet/build.sh")" \
        "$packet/build.sh" "$stem" >"$stem.build.log" 2>&1 ||
        { tail -40 "$stem.build.log"; exit 1; }
    grep -E '^test result:| [tT] .*([Dd]bAccountInfo.*(11visit_bytes|9visit_seq)|StoredCode.*(11deserialize|9serialize)|frame::frame$)' "$stem.build.log"
done
python3 -B "$here/extract.py" work --prefix "$name-" > "work/$name-compiler.json"
sha256sum "work/$name-compiler.json"
cmp "$here/compiler.json" "work/$name-compiler.json"
