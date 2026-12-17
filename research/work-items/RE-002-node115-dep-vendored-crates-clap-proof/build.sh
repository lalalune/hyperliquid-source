#!/usr/bin/env bash
set -euo pipefail
p=$(realpath "$(dirname "$0")")
mkdir -p work/clap-proof
cd work/clap-proof
for spec in unicode-width:0.1.14 bitflags:1.3.2 textwrap:0.11.0 clap:2.34.0; do
    name=${spec%:*}
    dir=$name-${spec#*:}
    sum=$(awk -v n="\"$name\"" '$1=="name"{ok=$3==n} ok && $1=="checksum"{gsub(/"/,"",$3);print $3}' "$p/../RE-002-node115-clap-alloc-roles-link/clap.lock")
    if [[ ! -f $dir.crate ]]; then
        curl -fsSL "https://static.crates.io/crates/$name/$dir.crate" -o "$dir.crate"
    fi
    echo "$sum  $dir.crate" | sha256sum -c -
    tar xf "$dir.crate"
done
compile() {
    rustc +1.95.0 -O --cap-lints allow -L . --crate-type rlib "$@"
}
compile --cfg 'feature="cjk"' --edition=2021 --crate-name unicode_width unicode-width-0.1.14/src/lib.rs
compile --edition=2018 --crate-name bitflags bitflags-1.3.2/src/lib.rs
compile --crate-name textwrap textwrap-0.11.0/src/lib.rs --extern unicode_width=libunicode_width.rlib
compile --crate-name clap --edition=2018 clap-2.34.0/src/lib.rs \
    --remap-path-prefix=clap-2.34.0=/home/ubuntu/hl/code_Mainnet/z_vendor/clap \
    --extern textwrap=libtextwrap.rlib --extern unicode_width=libunicode_width.rlib --extern bitflags=libbitflags.rlib
compile --edition=2021 --extern clap=libclap.rlib "$p/probe.rs" --emit=obj -o opt3.o
compile -Copt-level=2 --edition=2021 --extern clap=libclap.rlib "$p/probe.rs" --emit=obj -o probe.o
