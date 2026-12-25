#!/usr/bin/env bash
# Use a private empty directory for output and prebuilt archive dependency rlibs as inputs.
set -euo pipefail
src=$(cd "$1" && pwd)
target=$(cd "$2" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
deps=$(cd "$3" && pwd)
shift 3
cd "$target"
rustc +1.95.0 -vV
cp "$here/archive_tags.rs" .
mkdir -p tests/support
cp "$src"/tests/{binary_payload,envelope,map_binary,variant_bytes}.rs tests/
cp "$src"/tests/support/admission.rs tests/support/
cp "$src"/{lib,transaction,wire,checked}.rs .
cp archive_tags.rs tests/
cat > tests/group.rs <<'RS'
mod archive_tags;
mod binary_payload;
mod envelope;
mod map_binary;
mod variant_bytes;
RS
sha256sum *.rs tests/*.rs tests/support/admission.rs
args=()
for v in "$@"; do
    file=$deps/lib$v.rlib
    args+=(--extern "${v%-*}=$file")
    sha256sum "$file"
done
flags=(--edition=2024 -C debuginfo=0 -C codegen-units=1 -C strip=debuginfo -L "dependency=$deps")
rustc +1.95.0 "${flags[@]}" --crate-name node115_archive_block --crate-type rlib "${args[@]}" lib.rs -o libnode115_archive_block.rlib
rustc +1.95.0 "${flags[@]}" --test --crate-name archive_reader_checks "${args[@]}" --extern node115_archive_block=libnode115_archive_block.rlib tests/group.rs -o check
./check --test-threads=1 --nocapture
du -sh .
