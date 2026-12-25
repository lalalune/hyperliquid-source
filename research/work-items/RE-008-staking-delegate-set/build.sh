#!/bin/bash
# SPDX-License-Identifier: MIT
set -eu
root=$PWD
out=$root/work/${1:?joined build}/policy
mkdir "$out"
d="$root/work/$1/clock/full"
src="$root/research/work-items/RE-001-node115-l1shared-high-tag3"
cd "$out"
sed 's/pub struct Address(\[/pub struct Address(pub [/' "$d/ledger.rs" >ledger.rs
sed 's/\[u8; 20\]/Address/g' "$src/probe/src/lib.rs" >slice.rs
echo 'pub mod reference { use super::Address;' >>ledger.rs
sed '/^\/\//d' slice.rs >>ledger.rs
echo '}' >>ledger.rs
deps="$d/deps/release/deps"
args=(+1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Cllvm-args=-threads=3 -Ldependency="$deps" -Ccodegen-units=16 -Ldependency="$d/../base/release/deps")
externs=()
for dep in bytes anyhow tikv_jemallocator rmp_serde serde_json; do
    r=("$deps"/lib"$dep"-*.rlib)
    externs+=(--extern "$dep=${r[0]}")
done
chrono=("$d"/../base/release/deps/libchrono-*.rlib)
rustc "${args[@]}" --crate-type=rlib --crate-name=p "${externs[@]}" --extern chrono="$chrono" ledger.rs
sed '/safe fn initial_exempt/d;s/LazyLock::new(|| initial_exempt())/LazyLock::new(initial_exempt)/' "$d/../../selector.rs" >sel.rs
sed -n '/^const K2_0/,/^}/p' "$root/research/work-items/RE-010-node115-chain-ext-address-sets/probe/src/main.rs" |sed -e 's/: Address = \[/: Address = Address([/;s/\];$/]);/;s/BTreeSet<Address>/Set/;s/BTreeSet::new/Set::new/;s/insert(\(K2_.\))/insert(\1, ())/;' >>sel.rs
echo "static BASE: LazyLock<Set> = LazyLock::new(set2);" >>sel.rs
sed -n '/^const EXTRA:/,/^}/p' "$src/probe/src/main.rs" |sed 's/sets::Address = \[/Address = Address([/;s/^\];/]);/;s/fn expanded() -> Keys/fn initial_exempt() -> Set/;s/once(EXTRA)/once((EXTRA, ()))/' >>sel.rs
sed 's/BTreeMap/BTreeSet/g; s/<Address, ()>/<Address>/g;s/, ())/)/g;s/once((EXTRA))/once(EXTRA)/' sel.rs >set.rs
sed "s/BTreeMap/BTreeSet/g; s/<Address, ()>/<Address>/g; s/Option<\&'a ()>/Option<\&'a Address>/" "$d/multi.rs" >get.rs
sed "s/Option<\&'a Address>/bool/;s/Exemptions::get/Exemptions::contains/;s/\.get(validator).is_some()/\.contains(validator)/" get.rs >contains.rs
args+=(-Crelocation-model=pie --extern p=libp.rlib --crate-type=cdylib -Clto=thin -Clinker=true -Csave-temps)
for source in set sel; do
    rustc "${args[@]}" --crate-name=policy --out-dir "$source" "$source.rs"
done
for mode in normal contains; do
    flags=()
    if test "$mode" = contains; then flags+=(-Cllvm-args=-disable-branch-fold); fi
    rustc "${args[@]}" --crate-name=node115_error_drop "${flags[@]}" --out-dir "$mode" contains.rs
done
units=()
for f in normal/node115_error_drop.{p.p.*,node*}.o; do
 n=${f#normal/}; cmp "normal/${n%.o}.thin-lto-after-pm.bc" "contains/${n%.o}.thin-lto-after-pm.bc"
 case "$f" in
  *node115_error_drop.node*-cgu.2.*) tail="contains/$n";;
  *) units+=("$f");;
 esac
done
ld -r -o set.o set/policy.policy.*.o "${units[@]}" "$tail"
