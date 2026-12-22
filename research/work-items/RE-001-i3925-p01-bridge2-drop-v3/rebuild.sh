set -eu
p=research/work-items/RE-001-i3925-p01-bridge2-drop-v3
s=research/work-items/RE-001-node115-state-type-drop-glue/harness
t=${1:?empty target directory}
R=$(pwd)
rustc +1.95.0 -V
mkdir -p "$t/x/y/z"
ln -s "$R/src" "$t/src"
cp -R "$s" "$t/x/y/z/"
H=$t/x/y/z/harness
echo "lines removed from the RE-001-node115-state-type-drop-glue harness:"
grep -n "walk::<CValidator, DepositStats>" "$H/l/src/bridge.rs"
grep -n "keep_map::<alt_state_decode::CValidator, alt_state_decode::bridge::DepositStats>" "$H/k/src/kinds.rs"
sed -i "/walk::<CValidator, DepositStats>/d" "$H/l/src/bridge.rs"
sed -i "/keep_map::<alt_state_decode::CValidator, alt_state_decode::bridge::DepositStats>/d" "$H/k/src/kinds.rs"
echo "and, for the third copy (eth_id_to_deposit_votes drop inlined), the EthEventId vote-tracker users:"
grep -n "keep::<alt_state_decode::VoteTracker<alt_state_decode::HardQuorum, alt_state_decode::bridge::EthEventId," "$H/k/src/kinds.rs"
grep -n "keep::<alt_state_decode::VoteTrackerInner<alt_state_decode::HardQuorum, alt_state_decode::bridge::EthEventId," "$H/k/src/kinds.rs"
sed -i "/keep::<alt_state_decode::VoteTracker<alt_state_decode::HardQuorum, alt_state_decode::bridge::EthEventId,/d" "$H/k/src/kinds.rs"
sed -i "/keep::<alt_state_decode::VoteTrackerInner<alt_state_decode::HardQuorum, alt_state_decode::bridge::EthEventId,/d" "$H/k/src/kinds.rs"
sha256sum "$H/l/src/bridge.rs" "$H/k/src/kinds.rs" "$H/Cargo.lock"
vendor=$R/src/node115-risk-spot-hold-reserve/vendor
(cd "$H" && RUSTFLAGS="-C save-temps --remap-path-prefix=$vendor=/home/ubuntu/hl/code_Mainnet/z_vendor" CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$t/t" cargo +1.95.0 build --release --offline --locked > "$t/build.log" 2>&1) || echo "link step fails by design (allocator only declared); objects are written"
python3 -B $p/packet.py --verify "$t/t/release/deps"
