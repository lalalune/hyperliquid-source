#!/bin/bash
# SPDX-License-Identifier: MIT
set -eu
p=$(dirname "$0")
prev=research/work-items/RE-008-staking-delegate-ledger
out=work/${1:?fresh work directory}
mkdir "$out"
patch --batch --fuzz=0 -s -o "$out/base.rs" research/work-items/RE-008-node115-staking-identity-batch-20/probe.rs "$prev/ledger.patch"
cp "$prev/caller.rs" "$p/registration.rs" "$p/selector.rs" "$out/"
cd "$out"
sed -e '/pub struct Runtime {/{n;s/a: \[u32; 6\],/pub registered: Moment,\n        rest: [u32; 3],/;}' \
    -e 's/^        runtime: L1Map/        pub runtime: L1Map/' \
    -e '/pub struct Runtime {/i\    const _: () = assert!(std::mem::offset_of!(Runtime, disabled) == 24);' base.rs >ledger.rs
cat >>ledger.rs <<'RS'

const _: () = {
    use std::mem::{size_of, align_of, offset_of};
    use staking::{Runtime, Staking, UserError};
    assert!(offset_of!(Staking, runtime) == 0x288);
    assert!(size_of::<Runtime>() == 28 && align_of::<Runtime>() == 4);
    assert!(size_of::<(Address, Runtime)>() == 48);
    assert!(offset_of!(Runtime, registered) == 0);
    assert!(size_of::<Result<time::Moment, UserError>>() == 112);
    assert!(align_of::<Result<time::Moment, UserError>>() == 16);
};
RS
common=(+1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Cllvm-args=-threads=1)
rustc "${common[@]}" --crate-type=rlib --crate-name=p -Ccodegen-units=16 --emit=link,llvm-ir ledger.rs
args=("${common[@]}" --crate-type=lib -Crelocation-model=pie --extern p=libp.rlib --emit=obj,llvm-ir)
rustc "${args[@]}" --crate-name=reg -Ccodegen-units=16 registration.rs
rustc "${args[@]}" --crate-name=token_low -Cllvm-args=-disable-branch-fold caller.rs
ld -r -u change_delegation -u registration -o all.o libp.rlib reg.*.o token_low.o
mkdir borrow shifted
sed 's/validator: Address/validator: \&Address/;s/get(\&validator)/get(validator)/' registration.rs >borrow/reg.rs
sed 's/validator: Address/validator: \&Address/;s/registration(\&e.staking, \*validator)/registration(\&e.staking, validator)/' caller.rs >borrow/caller.rs
rustc "${args[@]}" --crate-name=reg -Ccodegen-units=16 --out-dir borrow borrow/reg.rs
rustc "${args[@]}" --crate-name=token_low -Cllvm-args=-disable-branch-fold --out-dir borrow borrow/caller.rs
ld -r -u change_delegation -o borrow.o libp.rlib borrow/reg.*.o borrow/token_low.o
# Move only the timestamp four bytes later within the same 28-byte row.
sed '/pub registered: Moment,/i\        lead: u32,
s/rest: \[u32; 3\]/rest: [u32; 2]/
s/registered) == 0/registered) == 4/' ledger.rs >shifted/ledger.rs
rustc "${common[@]}" --crate-type=rlib --crate-name=p -Ccodegen-units=16 --out-dir shifted shifted/ledger.rs
rustc "${common[@]}" --crate-type=lib -Crelocation-model=pie --extern p=shifted/libp.rlib --emit=obj \
    --crate-name=reg -Ccodegen-units=16 --out-dir shifted registration.rs
ld -r -u change_delegation -o shifted.o shifted/libp.rlib shifted/reg.*.o
# A borrow of a fresh copy, unlike the direct borrow, needs a temporary.
mkdir temporary
sed 's/registration(\&e.staking, validator)/registration(\&e.staking, \&{ *validator })/' borrow/caller.rs >temporary/caller.rs
rustc "${args[@]}" --crate-name=token_low -Cllvm-args=-disable-branch-fold --out-dir temporary temporary/caller.rs
ld -r -u change_delegation -o temporary.o libp.rlib borrow/reg.*.o temporary/token_low.o
rustc "${args[@]}" --crate-name=selector -Ccodegen-units=16 selector.rs
ld -r -o policy.o all.o selector.*.o
mkdir wrong
sed 's/Chain::Mainnet/Chain::Testnet/' selector.rs >wrong/selector.rs
rustc "${args[@]}" --crate-name=selector -Ccodegen-units=16 --out-dir wrong wrong/selector.rs
ld -r -o wrong.o all.o wrong/selector.*.o
