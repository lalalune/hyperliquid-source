#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
c=src/node115-three-digit-decimal
u=src/node115-utf8-admission/src/lib.rs
b=artifacts/node/115/hl-node
d=$(mktemp -d work/header.XXXXXX)
echo "RE-001 #3906 Linux x86-64"
rustc -V
objdump --version | head -1
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b" "$c/lib.rs" "$u"
readelf -Wr "$b" | grep '064dfca8 .*RELATIVE .*16815e0'
readelf -wf "$b" | grep -E ' FDE .*pc=0*(17985c0|1798c00|17a0950|16815e0)\.\.'
objdump -s --start-address=0x486238 --stop-address=0x486250 "$b"
for bounds in 17985c0:1798685 1798739:17987e2 179884e:17988eb 179896c:179897e 17989bf:1798a63 1798c00:1798c73 17a0950:17a09e6 1681770:16817d7; do
    objdump -d -Mintel --start-address=0x${bounds%:*} --stop-address=0x${bounds#*:} "$b" | cut -d'<' -f1 | sed 's/ *$//'
done
cargo test --offline --locked --manifest-path "$c/Cargo.toml" --lib --quiet
rustc --edition=2021 -O --crate-name admission --crate-type rlib "$u" -o "$d/libadmission.rlib"
for mode in debug opt corrupt; do
    cp "$c/lib.rs" "$d/lib.rs"
    flags=()
    if [[ $mode != debug ]]; then flags=(-O); fi
    if [[ $mode == corrupt ]]; then sed -i 's/":scheme" => 4/":scheme" => 5/' "$d/lib.rs"; fi
    rustc --edition=2024 "${flags[@]}" --crate-name decimal --crate-type rlib "$d/lib.rs" -o "$d/libdecimal.rlib"
    rustc --edition=2024 "${flags[@]}" "$p/probe.rs" --extern decimal="$d/libdecimal.rlib" --extern admission="$d/libadmission.rlib" -o "$d/test"
    echo "$mode"
    if [[ $mode == corrupt ]]; then
        if "$d/test" 2>"$d/error"; then exit 1; fi
        grep 'assertion .* failed' "$d/error"
    else
        "$d/test"
    fi
done
