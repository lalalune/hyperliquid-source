#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
alloc=research/work-items/RE-008-node115-consensus-identity-batch-23/source/node.rs
error=research/work-items/RE-008-node115-consensus-qc-error-drop-cgu16-bytes/src/main.rs
for kind in job tag default; do
    d=$1/$kind
    mkdir -p "$d"
    sed -n '/^use std::alloc/,/^static ALLOC/p' "$alloc" >"$d/node.rs"
    sed -n '/^#\[derive/,/^fn main()/p' "$error" | sed '$d' >>"$d/node.rs"
    cat "$p/task.rs" >>"$d/node.rs"
    (
        cd "$d"
        args=(-Cllvm-args=-inline-threshold=320 -Cllvm-args=-inline-cold-callsite-threshold=400)
        if [[ $kind = default ]]; then args=(-Cllvm-args=-inline-threshold=320); fi
        if [[ $kind = tag ]]; then
            sed -i '/^    V12,$/d; /^    BadA(String),/a\    V12,' node.rs
        fi
        rustc +1.95.0 --edition=2021 -Aunused -Copt-level=3 -Coverflow-checks=yes \
            -Ccodegen-units=16 -Clto=thin -Csave-temps -Cllvm-args=-threads=2 \
            -Clink-arg=-Wl,--unresolved-symbols=ignore-all "${args[@]}" node.rs
    )
done
(
    cd "$1"
    cp job/node.rs states.rs
    cat >>states.rs <<'STATES'
#[no_mangle]
fn waiting() -> Outcome<Verification> { Outcome::Waiting }
#[no_mangle]
fn success() -> Outcome<Verification> { Outcome::Done(Ok(())) }
#[no_mangle]
fn panicked(payload: Box<dyn Any + Send>) -> Outcome<Verification> { Outcome::Panicked(payload) }
STATES
    rustc +1.95.0 --edition=2021 --crate-type lib --emit=obj -Aunused -Copt-level=3 states.rs
)
