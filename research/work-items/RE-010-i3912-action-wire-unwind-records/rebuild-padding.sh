#!/usr/bin/env bash
# Run after rebuild-followup.sh in the same disposable worktree.
set -euo pipefail
packet=$(cd "$(dirname "$0")" && pwd)
i=$(dirname "$packet")
test "$(git rev-parse HEAD)" = e992f99cc2eb9860aee38629ffe98e6a337a196e
test -f work/struct.sh
test ! -e work/pad
test ! -e work/reply-neighbors
export CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0
d=$PWD/work/pad
mkdir -p "$d"
cat >"$d/adjacent.rs" <<'RS'

#[inline(never)]
pub fn inspect_owned_text(text: String, inspect: fn(&str)) {
    inspect(&text);
}
RS
for row in compact-order-decoder:order order-row-writer:encode set-global-px-array:set_global; do
    dir=${row%:*};lib=${row#*:}
    cp -r "$i/RE-010-i3912-$dir/probe" "$d/$lib"
    cat "$d/adjacent.rs" >>"$d/$lib/$lib/src/lib.rs"
    sed -i "/^fn main() {/a\    std::hint::black_box($lib::inspect_owned_text as fn(_, _));" "$d/$lib/app/src/main.rs"
    cargo +1.95.0 rustc --release --offline --locked -j2 --target x86_64-unknown-linux-gnu --target-dir "$d/$lib/target" --manifest-path "$d/$lib/Cargo.toml" -p app --bin app -- -Csave-temps -Clinker=true
done

if ! compgen -G 'work/hip3/release/deps/libtikv_jemallocator-*.rlib' >/dev/null; then
    CARGO_TARGET_DIR="$PWD/work/hip3" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
        --manifest-path research/work-items/RE-009-i3923-hip3-deploy-clone-115/harness/Cargo.toml \
        --release --offline --locked -j2
fi
(
mkdir -p "$d/envelope" "$d/signer"
i=research/work-items
deps=$PWD/work/hip3/release/deps
jem=("$deps"/libtikv_jemallocator-*.rlib)
test "${#jem[@]}" = 1
for key in envelope signer; do
  if [ "$key" = envelope ]; then f=$i/RE-009-node115-abci-action-envelope/probe.rs; else f=$i/RE-010-node115-action-signer-entry/driver.rs; fi
  sed '/^fn main() {/a\    std::hint::black_box(inspect_owned_text as fn(_, _));' "$f" >"$d/$key/main.rs"
  cat "$d/adjacent.rs" >>"$d/$key/main.rs"
done
(cd "$d/envelope"; rustc +1.95.0 --edition=2021 --crate-type=bin --emit=obj -O -Coverflow-checks=yes -Ccodegen-units=3 -Clto=thin -Cllvm-args=-threads=2 --crate-name=probe -L "dependency=$deps" --extern "tikv_jemallocator=$jem" main.rs)
source <(sed -e '/^# Change only/,$d' work/struct.sh)
d=$PWD/work/pad
out=$work/struct-proof/1
"${rust[@]}" -Clto=thin -Csave-temps -Clinker=true --crate-name signing "${args[@]}" -L "dependency=$out" \
 --extern "recovered=$work/entry-proof/1/libsigning.rlib" --extern "typed=$out/libtyped.rlib" --out-dir "$d/signer" "$d/signer/main.rs"
)

python3 -B research/work-items/RE-010-i3912-action-reply-converters/build.py work/reply-neighbors
h=work/reply-neighbors/RE-015-node115-action-error-describe/harness
cat >> "$h/msgs/src/lib.rs" <<'RS'

#[inline(never)]
pub fn with_message(message: String, visit: fn(&str)) {
    visit(&message);
}
RS
sed -i '/^fn main() {/a\    std::hint::black_box(msgs::with_message as fn(_, _));' "$h/app/src/main.rs"
export CARGO_TARGET_DIR=$PWD/work/reply-neighbors/target RUSTFLAGS='-C link-arg=-Wl,--emit-relocs -Csave-temps'
cargo +1.95.0 build --manifest-path "$h/Cargo.toml" --release --offline --locked -j2
python3 -B "$packet/followup.py" --padding --objects work
