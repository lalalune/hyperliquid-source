#!/bin/bash
# SPDX-License-Identifier: MIT
set -eu
source=research/work-items/RE-008-alt-state-type-decoders/harness/state
o="$PWD/work/json5/${1:?fresh work name}"
mkdir -p "$o/probes"
test ! -e "$o/probes/state"
cp -R "$source" "$o/probes/state"
file="$o/probes/state/l/src/lib.rs"
sed -i '
/pub struct EpochState {/s/pub start_time:/#[serde(default = "missing::unix_epoch")] pub start_time:/
s/L1Map<User, Proposal>/L1Map<Hash32, Proposal>/g
/^    use_it::<CStaking>/a\    walk::<Hash32, Proposal>(std::hint::black_box(Default::default()));\n    walk::<Round, std::collections::BTreeSet<CSigner>>(std::hint::black_box(Default::default()));\n    walk_set::<CValidator>(std::hint::black_box(Default::default()));\n    std::hint::black_box(std::ptr::drop_in_place::<Store<Hash32, Proposal>> as unsafe fn(_));\n    std::hint::black_box(std::ptr::drop_in_place::<CValidatorStakes> as unsafe fn(_));\n    walk_set::<CSigner>(std::hint::black_box(Default::default()));
/walk_set::<User>/d
' "$file"
cat >>"$file" <<'RUST'

#[used]
#[no_mangle]
pub static STAKING_OFFSETS: [usize; 27] = {
    use std::mem::offset_of;
    macro_rules! fields {
        ($($name:ident),*) => { [size_of::<CStaking>(), $(offset_of!(CStaking, $name)),*] };
    }
    fields!(stakes, allowed_validators, allow_all_validators, broadcasters,
            validator_to_profile, delegations, proposals, stakes_decay_bucket_guard,
            jailed_signers, jvt, jail_until, signer_to_last_manual_unjail_time,
            retired_signers, native_token_reserve, stage_reward_bucket_guard,
            validator_to_staged_rewards, distribute_reward_bucket_guard, user_states,
            pending_withdrawals, self_delegation_requirement, disabled_validators,
            disabled_node_ips, validator_to_state, lsc, gms, vms)
};
RUST
if test "${2-named}" != wrapper; then
sed -i '
/^pub struct VoteTrackerInner</ {
 n
 /derive(De)/!q 1
 c\type VoteTracker<P,K,V,A,B,S> = VoteTrackerInner<P,K,V,A,B,S>;
}
/^pub struct VoteTracker</d
s/Self(VoteTrackerInner { name: name.to_string(), hsc, i })/Self { name: name.to_string(), hsc, i }/
' "$file"
fi
if test "${2-named}" = named; then
    find "$o/probes/state/l/src" -name "*.rs" -exec sed -i "s/VoteTrackerInner/RawSignatureTracker/g" {} +
fi
vendor="$PWD/src/node-runtime/vendor"
target=/home/ubuntu/hl/code_Mainnet/z_vendor
export CARGO_TARGET_DIR="$o"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C linker=true --remap-path-prefix=$vendor/serde_core-1.0.229=$target/serde_core --remap-path-prefix=$vendor/rmp-serde-1.3.0=$target/rmp-serde --remap-path-prefix=$vendor/serde_json-1.0.154=$target/serde_json"
cd "$o/probes/state"
cargo +1.95.0 rustc -p alt_state_decode_bin --release --offline --locked -j4 \
    --target x86_64-unknown-linux-gnu --features full,vote-tracker,io-drop-value \
    --config "profile.release.package.alt_state_decode.codegen-units=11" -- -Cllvm-args=-import-instr-limit=95
