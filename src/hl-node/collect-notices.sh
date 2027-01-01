#!/bin/sh
# Copy the licence notices of everything linked into hl-node to a directory.
# Usage (from the repository root): collect-notices.sh <output directory>
set -eu

out=${1:?output directory}
root=$(pwd)
[ ! -e "$out" ] || { echo "collect-notices: $out already exists" >&2; exit 1; }
mkdir -p "$out"
cp LICENSE "$out/LICENSE"

# The Rust standard library is linked statically. Its notice file leaves out the packages
# that its backtrace module links; their texts are in the notices of the whole toolchain.
# That file has no section for addr2line 0.25.1, the version library/Cargo.lock of Rust 1.95.0
# selects and #115 names, so its licence files are kept in src/hl-node/notices.
case $(rustc --version) in
    "rustc 1.95.0 "*) ;;
    *) echo "collect-notices: update the standard library packages for $(rustc --version)" >&2; exit 1 ;;
esac
doc=$(rustc --print sysroot)/share/doc/rust
mkdir "$out/rust"
cp "$doc/COPYRIGHT-library.html" "$out/rust/"
cp -R src/hl-node/notices/addr2line-0.25.1 "$out/rust/"
for package in adler2-2.0.1 memchr-2.7.6 miniz_oxide-0.8.9 object-0.37.3; do
    awk -v end="$package</h3>" '/<h3>/ { on = substr($0, length($0) - length(end)) == " " end } on' \
        "$doc/COPYRIGHT.html" > "$out/rust/$package.html"
    grep -q 'LICENSE-MIT' "$out/rust/$package.html" ||
        { echo "collect-notices: no notice for $package" >&2; exit 1; }
done

# crate-paths must differ from PACKAGES by more than case: a case-insensitive disk makes them one file.
tree=$(cargo tree --offline --locked --manifest-path src/hl-node/Cargo.toml \
    --target x86_64-unknown-linux-gnu --edges normal,no-proc-macro --prefix none --format '{p}')
printf '%s\n' "$tree" | sed -n 's/^.* (\(.*\/vendor\/[^/)]*\)).*$/\1/p' | LC_ALL=C sort -u > "$out/crate-paths"
[ -s "$out/crate-paths" ] || { echo "collect-notices: no vendored package found" >&2; exit 1; }

seen_names=
while IFS= read -r crate; do
    name=${crate##*/}
    # Two vendored copies of one crate version (different vendor/ parents)
    # share this basename; copying both into $out/$name would silently
    # overwrite the first copy's licence files with the second's.
    case "
$seen_names
" in
        *"
$name
"*) echo "collect-notices: duplicate crate directory name $name ($crate)" >&2; exit 1 ;;
    esac
    seen_names="$seen_names
$name"
    files=$(cd "$crate" && find . -type f \( -iname 'licen[sc]e*' -o -iname 'copying*' -o -iname 'copyright*' \
        -o -iname 'notice*' -o -iname 'unlicense*' -o -ipath './licenses/*' \) ! -name '*.rs' | LC_ALL=C sort)
    [ -n "$files" ] || { echo "collect-notices: $crate has no licence file" >&2; exit 1; }
    printf '%s\n' "$files" | while IFS= read -r file; do
        mkdir -p "$out/$name/$(dirname "$file")"
        cp "$crate/$file" "$out/$name/$file"
    done
    # Compiled files whose own header alone has a notice that binaries must include. The test derives them.
    case $name in
        librocksdb-sys-*) sources='rocksdb/util/xxhash.cc rocksdb/util/xxph3.h snappy/snappy-c.cc' ;;
        zstd-sys-*) sources=zstd/lib/dictBuilder/divsufsort.c ;;
        *) sources= ;;
    esac
    for file in $sources; do
        mkdir -p "$out/$name/$(dirname "$file")"
        cp "$crate/$file" "$out/$name/$file"
    done
done < "$out/crate-paths"

sed "s|^$root/||" "$out/crate-paths" > "$out/PACKAGES"
rm "$out/crate-paths"
