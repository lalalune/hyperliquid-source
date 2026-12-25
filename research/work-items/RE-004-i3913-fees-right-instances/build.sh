#!/bin/bash
# build.sh OUT: compile the four harnesses with rustc 1.95.0 for x86_64-unknown-linux-gnu, offline, and copy their objects to OUT.
# Set CARGO_TARGET_DIR. Nothing is linked and nothing is run.
set -e
H=$(cd "$(dirname "$0")" && pwd); R=$(cd "$H/../../.." && pwd); W=$R/research/work-items; T=$CARGO_TARGET_DIR; X=x86_64-unknown-linux-gnu; O=$1
mkdir -p "$T" "$O/w12" "$O/pairs" "$O/newtypes"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=/usr/bin/true
J=(--config "target.$X.jemalloc.rustc-link-lib=[\"jemalloc\"]" --config "target.$X.jemalloc.rustc-cfg=[\"prefixed\"]")
rustc +1.95.0 --version
# 0x28b7cf0: the wave 6 source with the eight field names of #115
python3 "$H/keys.py" "$W/RE-009-i3923-abci-exchange-locus-wave6/exchange_locus_wave6.rs" "$T/exchange_locus_wave6.rs"
rustc +1.95.0 --edition=2021 --target=$X --crate-type=lib -C opt-level=3 -C overflow-checks=true -C codegen-units=1 --emit=obj -o "$O/tracker.o" "$T/exchange_locus_wave6.rs"
# 0x3d33bc0 and 0x3d34830: the wave 12 harness with two field names of #115
rm -rf "$T/w12"; cp -R "$W/RE-009-i3923-abci-rmp-serde-wave12/abci_rmp_harness" "$T/w12"
python3 "$H/keys.py" "$W/RE-009-i3923-abci-rmp-serde-wave12/abci_rmp_harness/src/lib.rs" "$T/w12/src/lib.rs"
sed "s#\"../../../../src/#\"$R/src/#" "$T/w12/Cargo.toml" > "$T/w12/c" && mv "$T/w12/c" "$T/w12/Cargo.toml"
sed "s#\"../../../../src/#\"$R/src/#" "$T/w12/base_l1map/Cargo.toml" > "$T/w12/c" && mv "$T/w12/c" "$T/w12/base_l1map/Cargo.toml"
rm -f "$T/$X/release/deps"/abci_rmp_w12*
(cd "$T/w12"; cargo +1.95.0 rustc --release --offline --target $X --bin abci_rmp_w12 -- -C save-temps)
cp "$T/$X/release/deps"/abci_rmp_w12*.o "$O/w12/"
for n in pairs newtypes; do
  rm -rf "$T/$n" "$T/$X/release/deps"/fees_$n*; cp -R "$H/$n" "$T/$n"
  sed "s#\"../../../../src/#\"$R/src/#" "$T/$n/Cargo.toml" > "$T/$n/c" && mv "$T/$n/c" "$T/$n/Cargo.toml"
  (cd "$T/$n"; cargo +1.95.0 rustc --release --offline --target $X "${J[@]}" -- -C save-temps)
  cp "$T/$X/release/deps"/fees_$n*.rcgu.o "$O/$n/"
done
