#!/usr/bin/env bash
# From repo root, use the vendored envelope archive dependencies. No target or probe is run.
set -euo pipefail
: "${1:?new output directory}" "${2:?envelope-link build directory containing vec3/archive.cmd}"
p=$(cd "$(dirname "$0")" && pwd)
mkdir "$1"
root=$(realpath "$1")
prior=$(realpath "$2")
export ARCHIVE_CMD="$prior/vec3/archive.cmd" DEPS="${DEPS:-$prior/target/release/deps}"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1
test -d "$DEPS" && test -s "$ARCHIVE_CMD"
case "${3:-}" in
    --linked) modes=(linked) ;;
    '') modes=(jem scalars linked) ;;
    *) exit 2 ;;
esac
python3 -B "$p/stage.py" "$root/reader.rs"
if [[ -z "${3:-}" ]]; then
    mkdir "$root/trial"
    cp "$root/reader.rs" "$p"/{link.sh,entry.rs} "$root/trial/"
    chmod +x "$root/trial/link.sh"
    cat "$root/reader.rs" "$p/retain.rs" >"$root/trial/retained.rs"
    cat "$root/trial/retained.rs" "$p/tests.rs" >"$root/trial/check.rs"
    OUT="$root/trial" bash "$p/compile.sh" 2>&1 | tee "$root/trial/commands.log"
fi

rlib() {
    python3 -B - "$1" "$2" "$DEPS" <<'PY'
import pathlib, shlex, sys
cmd = pathlib.Path(sys.argv[1]).read_text()
item, = [s.split("=", 1)[1] for s in shlex.split(cmd) if s.startswith(sys.argv[2]+"=")]
path = pathlib.Path(sys.argv[3])/pathlib.Path(item).with_suffix(".rlib").name
assert path.is_file()
print(path)
PY
}
flags=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=4 -Cllvm-args=-threads=1 -L "dependency=$DEPS")
extra=()
for dep in base64 rmp_serde serde; do
    item=$(rlib "$ARCHIVE_CMD" "$dep")
    sha256sum "$item"
    extra+=(--extern "$dep=$item")
done
jem=$(rlib "$prior/vec3/application.cmd" tikv_jemallocator)
for mode in "${modes[@]}"; do
    (
        d="$root/$mode"
        mkdir -p "$d/objects" "$d/library"
        cd "$d"
        cp "$p/link.sh" .
        chmod +x link.sh
        name=lookup38
        if [[ "$mode" == jem ]]; then
            cp "$root/trial/retained.rs" .
            file="$root/trial/liblookup38.rlib"
            cat "$p/entry.rs" > entry.rs
            printf '\n#[global_allocator]\nstatic ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;\n' >>entry.rs
        else
            if [[ "$mode" == linked ]]; then name=archive_lookup; fi
            cat "$root/reader.rs" "$p/retain.rs" "$p/scalars.rs" >retained.rs
            sed "s/^use archive_lookup::/use $name::/" "$p/application.rs" >entry.rs
            flags+=("${extra[@]}")
            file="$d/lib$name.rlib"
            set -x
            rustc +1.95.0 "${flags[@]}" --crate-name "$name" --crate-type lib --emit=obj --out-dir library retained.rs
            rustc +1.95.0 "${flags[@]}" --crate-name "$name" --crate-type rlib -Cembed-bitcode=yes -o "$file" retained.rs
        fi
        set -x
        sha256sum retained.rs entry.rs "$jem"
        rustc +1.95.0 "${flags[@]}" --crate-name root --crate-type bin -Clto=thin -Cembed-bitcode=yes \
            --extern "$name=$file" --extern "tikv_jemallocator=$jem" \
            -Clinker-flavor=gcc -Clinker="$d/link.sh" -Clink-arg=-fuse-ld=lld -Cstrip=debuginfo \
            -Clink-arg=-Wl,--threads=1 -Clink-arg=-Wl,--emit-relocs entry.rs -o probe
        sha256sum probe
    ) 2>&1 | tee "$root/$mode.log"
done
