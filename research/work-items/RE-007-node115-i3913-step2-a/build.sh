#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
p=research/work-items/RE-007-node115-i3913-step2-a
w=work/i3913-step2-a
base=ad57256cb8bdb283786f717dc0d89eaaab1ae9a2
input=$w/input
ledger=$input/src/node115-fees/indexed-credit
prev=$input/research/work-items/RE-004-fees-indexed-distribution
mkdir -p "$w"
export TMPDIR="$PWD/$w" CARGO_HOME="$PWD/$w/cargo" CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
rustc +1.95.0 -Vv
cargo +1.95.0 -V
# Use the original source trees even after new component registrations.
mapfile -t paths < "$p/inputs.txt"
mkdir -p "$input"
export GIT_OPTIONAL_LOCKS=0 GIT_NO_LAZY_FETCH=1
git archive --format=tar "$base" -- "${paths[@]}" | tar -xf - -C "$input"
printf 'base %s\n' "$base"
sha256sum "$ledger"/{Cargo.toml,Cargo.lock,src/lib.rs} "$prev"/{distribution.rs,fixtures.rs,replay.py} "$input"/tools/fees_credit_distribution_115.py
deps=$w/pinned/release/deps
cargo +1.95.0 build --offline --locked --release -j1 --manifest-path "$ledger/Cargo.toml" --target-dir "$w/pinned" >"$w/cargo.log" 2>&1 || {
    tail -30 "$w/cargo.log"
    exit 1
}
common=(+1.95.0 --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=1)
flags=("-L" "dependency=$deps")
for name in indexmap node115_base node115_assets node115_fees; do
    libs=("$deps/lib$name"-*.rlib)
    test "${#libs[@]}" -eq 1 && test -f "${libs[0]}" || exit 1
    sha256sum "${libs[0]}"
    flags+=(--extern "$name=${libs[0]}")
done
tuning=(-Crelocation-model=pie -Cllvm-args=-rotation-max-header-size=0 -Cllvm-args=-disable-lsr -Cllvm-args=-x86-cmov-converter=false -Cllvm-args=-disable-early-taildup)
for run in prior a b; do
    d=$w/$run
    mkdir -p "$d"
    cat "$ledger/src/lib.rs" > "$d/lib.rs"
    echo 'pub mod distribution;' >> "$d/lib.rs"
    extra=()
    if test "$run" = prior; then
        cp "$prev/distribution.rs" "$d/"
    else
        cp "$p/distribution.rs" "$d/"
        rustc "${common[@]}" --crate-type=rlib --crate-name report_115 "$p/report.rs" --out-dir "$d"
        extra=("${tuning[@]}" --extern "report_115=$d/libreport_115.rlib")
    fi
    rustc "${common[@]}" "${flags[@]}" "${extra[@]}" --crate-name ledger --crate-type=rlib --emit=obj,link \
        "--remap-path-prefix=$d=ledger" "$d/lib.rs" --out-dir "$d"
    sha256sum "$d/ledger.o"
done
cmp "$w/a/ledger.o" "$w/b/ledger.o"
cmp "$w/a/libreport_115.rlib" "$w/b/libreport_115.rlib"
rustc "${common[@]}" "${flags[@]}" -L "dependency=$w/a" --extern "ledger=$w/a/libledger.rlib" "$prev/fixtures.rs" -o "$w/fixtures"
