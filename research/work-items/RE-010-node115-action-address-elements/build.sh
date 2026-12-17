#!/usr/bin/env bash
set -eu
work="$PWD/work/action-wire-115"
build="$work/entry-proof"
target=x86_64-unknown-linux-gnu
t="$work/domain-proof/target"
u="$work/curve-locked/target"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}"
rustc +1.95.0 --version
cargo +1.95.0 --version
args=()
for name in ethers_core tikv_jemallocator anyhow secp256k1 serde rmp_serde; do
    dir=$t
    if test "$name" = secp256k1; then dir=$u; fi
    lib=("$dir/$target/release/deps"/lib"$name"-*.rlib)
    test "${#lib[@]}" = 1
    args+=(--extern "$name=${lib[0]}")
done
for dir in "$t" "$u"; do
    args+=(-L "dependency=$dir/$target/release/deps" -L "dependency=$dir/release/deps")
done
rust=(rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes --target "$target")
src="work/action-wire-115/address-proof"
mkdir -p "$src"
# Keep the prior harness, tuples and dependency inputs. Only the two roles change.
python3 - "$work/inner-proof/driver.rs" "$src/driver.rs" <<'PY'
from pathlib import Path
import sys
original, driver = map(Path, sys.argv[1:])
source = original.read_text()
for old, new in [
    ("type Inner<'a> = (H160, H160,", """#[repr(transparent)]
#[derive(Serialize, Clone, Copy)]
struct AddressElement(H160);
type Inner<'a> = (AddressElement, AddressElement,"""),
    ("(envelope.payload.user, envelope.payload.signer, &action)",
     "(AddressElement(envelope.payload.user), AddressElement(envelope.payload.signer), &action)"),
]:
    assert source.count(old) == 1
    source = source.replace(old, new)
driver.write_text(source)
PY
for i in 1 2; do
    out="$src/$i"
    mkdir -p "$out"
    "${rust[@]}" -Clto=thin -Csave-temps -Cllvm-args=--import-instr-limit=65 \
        --crate-name signing "${args[@]}" \
        --extern "recovered=$build/$i/libsigning.rlib" --extern "typed=$build/$i/libtyped.rlib" \
        --out-dir "$out" "$src/driver.rs"
done
