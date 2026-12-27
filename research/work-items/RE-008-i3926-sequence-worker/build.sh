#!/usr/bin/env bash
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
root=$PWD
source_dir=$root/research/work-items/RE-008-node115-consensus-identity-batch-18/source
out=$(realpath -m "$1")
mkdir -p "$out"
echo "2289a9a5a9f2553d40e365c5ed91397cc31392b9c1990e098729ec028ae9fd4d  src/net-utils/Cargo.lock" | sha256sum -c -
CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true CARGO_PROFILE_RELEASE_LTO=thin \
    cargo +1.95.0 build -j2 --release --offline --locked --manifest-path src/net-utils/Cargo.toml \
    --features channels,peer-response --target-dir "$out/target"
cd "$out"
deps=target/release/deps
flags=(+1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ldependency="$deps" -Ldependency=. -Cembed-bitcode=yes)
for dep in tokio chrono tiny_keccak parking_lot; do
    libs=("$deps"/lib"$dep"-*.rlib)
    test "${#libs[@]}" = 1 && test -f "${libs[0]}" || exit 1
    flags+=(--extern "$dep=${libs[0]}")
done
rustc +1.95.0 -O -Cembed-bitcode=yes --edition=2021 --cfg 'feature="std"' --crate-name rustc_hash --crate-type rlib \
    "$root/src/node115-base/vendor/rustc-hash-2.1.0/src/lib.rs"
flags+=(--extern rustc_hash=librustc_hash.rlib -Ccodegen-units=1 -Cllvm-args=-disable-nounwind-inference)
head -191 "$source_dir/messages.rs" >messages.rs
cat "$packet/network.rs" >>messages.rs
rustc "${flags[@]}" --crate-type rlib messages.rs
flags+=(--extern messages=libmessages.rlib)
sed '1d; /^type Receiver/,$d' "$source_dir/channels.rs" >prefix.rs
cat "$packet/defs.rs" "$packet/register.rs" "$packet/poll.rs" >worker.rs
cat prefix.rs worker.rs >node.rs
rustc "${flags[@]}" -Cllvm-args=-inline-threshold=225 --crate-type rlib node.rs
echo 'fn main(){node::run()}' >main.rs
rustc "${flags[@]}" --extern node=libnode.rlib -Clinker=true -Cllvm-args=-inline-threshold=225 -Csave-temps -Clto=thin main.rs
# Only exercise synthetic channels, the system allocator and an injected clock.
{ head -4 prefix.rs; cat worker.rs "$packet/tests.rs"; } >synthetic.rs
rustc "${flags[@]}" -Clto=thin --test synthetic.rs -o synthetic
./synthetic
