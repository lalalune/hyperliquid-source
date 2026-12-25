#!/usr/bin/env bash
# Build the harnesses of verify.py into OUT (outside research/). Usage: build.sh OUT [name ...]
# rustc/cargo 1.95.0, offline. Nothing that is built here is run. CRATE_DIR may name a cargo directory source
# (one unpacked folder per NAME-VERSION) for packages that the local cargo cache lacks.
set -euo pipefail
R=$PWD; I=$R/research/work-items; P=$I/RE-002-i11364-unwind-sweep-vaults-closing
mkdir -p "$1"; O=$(cd "$1" && pwd); shift
export CARGO_INCREMENTAL=0
T=(--target x86_64-unknown-linux-gnu)
SAVE="-Csave-temps -Clinker=true"

source_in() { # a copied harness: absolute paths into the checkout, and CRATE_DIR if given
    find "$1" -name Cargo.toml -print0 | xargs -0 sed -i -E "s@\"(\.\./){4,5}(src|research)/@\"$R/\2/@g"
    [ -z "${CRATE_DIR:-}" ] && return 0
    mkdir -p "$1/.cargo"
    printf '[source.crates-io]\nreplace-with = "v"\n[source.v]\ndirectory = "%s"\n' "$CRATE_DIR" >"$1/.cargo/config.toml"
}
harness() { # harness NAME PACKET [file that gets tail.rs ...]
    local n=$1 src=$2; shift 2
    rm -rf "$O/$n"; mkdir -p "$O/$n"
    cp -r "$I/$src/harness" "$O/$n/harness"
    source_in "$O/$n/harness"
    for f in "$@"; do cat "$P/tail.rs" >>"$O/$n/harness/$f"; done
}
build() { # build NAME FLAGS [cargo options]
    local n=$1 flags=$2; shift 2
    (cd "$O/$n/harness" && RUSTFLAGS="$flags" cargo +1.95.0 build --release --offline --locked -j4 --target-dir "$O/$n/out" "$@")
}

packet-script() { # packet-script NAME PACKET RUN: the packet's own build.sh with another output folder and only RUN
    rm -rf "$O/$1"; mkdir -p "$O/$1" work
    local l=work/unwind-closing-$1; rm -rf "$l"; mkdir -p "$l"
    sed "s@^out=.*@out=$l@; s/for run in first second/for run in $3/" "$I/$2/build.sh" >"$O/$1/build.sh"
    bash "$O/$1/build.sh"; mv "$l" "$O/$1/out"
}
subaccount-writers() { packet-script subaccount-writers RE-001-node115-l1-subaccount-writers first; }

# Harnesses whose function was the last FDE of its object: tail.rs is appended, nothing else changes.
batch-1-tail() { harness batch-1-tail RE-007-node115-vaults-identity-batch-1 l1/src/sub_account.rs l1/src/vault.rs eq/src/lib.rs
    build batch-1-tail "$SAVE" "${T[@]}"; }
batch-5-tail() { harness batch-5-tail RE-007-node115-vaults-identity-batch-5 eq/src/lib.rs; build batch-5-tail "$SAVE" "${T[@]}"; }
deposit-core-tail() { harness deposit-core-tail RE-001-i3925-vaults-deposit-core-match eq/src/lib.rs; build deposit-core-tail "$SAVE" "${T[@]}"; }
snapshot-tail() { # RE-010-i3925-vaults-snapshot-collector/build.sh without its test run, plus tail.rs
    local o=$O/snapshot-tail f=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes)
    rm -rf "$o"; mkdir -p "$o/out"
    cargo +1.95.0 build -p tikv-jemallocator --manifest-path "$I/RE-001-i3925-vaults-deposit-shares-narrow/harness/Cargo.toml" \
        --target-dir "$o/deps" --locked --offline --release -j4
    rustc +1.95.0 "${f[@]}" -Cembed-bitcode=yes --crate-name=base --crate-type=rlib "$I/RE-010-i3925-vaults-deposit-snapshot/base.rs" -o "$o/libbase.rlib"
    cat "$I/RE-010-i3925-vaults-snapshot-collector/snapshot.rs" "$P/tail.rs" >"$o/out/snapshot.rs"
    (cd "$o/out" && rustc +1.95.0 "${f[@]}" --crate-name=snapshot -Clto=thin -Ccodegen-units=1 -Csave-temps -Clinker=true snapshot.rs \
        --extern base="$o/libbase.rlib" -L dependency="$o/deps/release/deps" \
        --extern tikv_jemallocator="$(echo "$o"/deps/release/deps/libtikv_jemallocator-*.rlib)" -o "$o/out/snapshot")
}

ALL=(subaccount-writers batch-1-tail batch-5-tail deposit-core-tail snapshot-tail)
[ $# -gt 0 ] || set -- "${ALL[@]}"
rustc +1.95.0 -V
for n in "$@"; do
    set +e; (set -e; "$n") >"$O/$n.log" 2>&1; code=$?; set -e
    if [ $code = 0 ]; then echo "ok $n"; else echo "FAILED $n: $(grep -m1 ^error "$O/$n.log")"; exit 1; fi
done
