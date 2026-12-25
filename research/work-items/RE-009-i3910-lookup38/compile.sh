#!/usr/bin/env bash
set -euo pipefail
: "${DEPS:?Rust dependencies directory}" "${OUT:?new output directory}" "${ARCHIVE_CMD:?archive.cmd}"
mkdir -p "$OUT"
cd "$OUT"
mkdir -p objects unretained library
flags=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=4 -Cllvm-args=-threads=1 -L "dependency=$DEPS")
for name in base64 serde rmp_serde; do
    file=$(python3 -B -c 'import pathlib,shlex,sys
path=pathlib.Path(sys.argv[1])
item,=[s.split("=",1)[1]for s in shlex.split(path.read_text()) if s.startswith(sys.argv[2]+"=")]
print(pathlib.Path(item).with_suffix(".rlib").name)' "$ARCHIVE_CMD" "$name")
    sha256sum "$DEPS/$file"
    flags+=(--extern "$name=$DEPS/$file")
done
sha256sum reader.rs retained.rs check.rs entry.rs
rustc +1.95.0 -Vv
set -x
rustc +1.95.0 "${flags[@]}" --crate-name lookup38 --crate-type lib --emit=obj --out-dir unretained reader.rs
rustc +1.95.0 "${flags[@]}" --crate-name lookup38 --crate-type lib --emit=obj --out-dir library retained.rs
rustc +1.95.0 "${flags[@]}" --crate-name lookup38 --crate-type rlib -Cembed-bitcode=yes -o liblookup38.rlib retained.rs
rustc +1.95.0 "${flags[@]}" --crate-name root --crate-type bin -Clto=thin -Cembed-bitcode=yes \
    --extern lookup38="$PWD/liblookup38.rlib" -Clinker-flavor=gcc -Clinker="$PWD/link.sh" -Clink-arg=-fuse-ld=lld -Cstrip=debuginfo \
    -Clink-arg=-Wl,--threads=1 -Clink-arg=-Wl,--emit-relocs entry.rs -o probe
sha256sum probe
set +x
for name in unretained library objects; do
    nm -S --radix=d "$name"/*.o |grep -E ' [tT] _ZN9rmp_serde6decode25Deserializer.*any_inner'
done
rustc +1.95.0 "${flags[@]}" --crate-name check38 --test -Clto=thin -Cembed-bitcode=yes \
    -Clink-arg=-Wl,--threads=1 -Cstrip=debuginfo check.rs -o check
./check --test-threads=1
