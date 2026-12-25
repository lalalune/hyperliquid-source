#!/bin/bash
# Usage: build.sh OUTPUT. Two equal builds (a, b) and three controls. Nothing built here is run.
# The source is main.rs of RE-004-node115-token-info-vec-clone plus one more user of Vec<String>::clone.
set -eu
main=research/work-items/RE-004-node115-token-info-vec-clone/main.rs
other='    black_box(<Vec<String> as Clone>::clone as *const ());'
while read -r mode units opts; do
    out=$1/$mode
    mkdir -p "$out"
    if [ "$mode" = alone ]; then cp "$main" "$out/main.rs"; else sed "s/^fn main() {\$/&\n$other/" "$main" > "$out/main.rs"; fi
    cp research/work-items/RE-001-foundation-entry-2dba5e0/allocator.rs "$out/"
    # shellcheck disable=SC2086
    (cd "$out" && rustc +1.95.0 --edition=2021 --target=x86_64-unknown-linux-gnu \
        -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units="$units" -Csymbol-mangling-version=v0 \
        -Clto=thin -Csave-temps -Clinker=true --crate-name=probe $opts main.rs -o probe) < /dev/null
    find "$out" -type f ! -name 'probe.probe.*.rcgu.o' -delete
done <<'MODES'
a 16
b 16
units4 4
integer 16 --cfg integer
alone 16
MODES
