#!/bin/bash
set -eu
name=$1
dst="work/json5/$name/probes/state"
mkdir -p "$(dirname "$dst")"
test ! -e "$dst"
cp -R research/work-items/RE-008-alt-state-type-decoders/harness/state "$dst"
file=$dst/l/src/lib.rs
sed -i '
/pub struct EpochState {/s/pub start_time:/#[serde(default = "missing::unix_epoch")] pub start_time:/
s/L1Map<User, Proposal>/L1Map<Hash32, Proposal>/g
/^    use_it::<CStaking>/a\    walk_set::<CValidator>(std::hint::black_box(Default::default()));\n    std::hint::black_box(std::ptr::drop_in_place::<Store<Hash32, Proposal>> as unsafe fn(_));\n    std::hint::black_box(std::ptr::drop_in_place::<CValidatorStakes> as unsafe fn(_));\n    walk_set::<CSigner>(std::hint::black_box(Default::default()));
' "$file"
if [[ ${2:-base} == rounds ]]; then
    sed -i '/^    use_it::<CStaking>/a\    walk::<Round, std::collections::BTreeSet<CSigner>>(std::hint::black_box(Default::default()));' "$file"
fi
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
export CARGO_TARGET_DIR="$PWD/work/json5/$name"
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C linker=true --remap-path-prefix=$PWD/src/node-runtime/vendor/serde_json-1.0.154=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json"
cd "$dst"
cargo +1.95.0 rustc -p alt_state_decode_bin --release --offline --locked --target x86_64-unknown-linux-gnu -j1 --features json,vote-tracker --config "profile.release.package.alt_state_decode.codegen-units=4" -- -Cllvm-args=-import-instr-limit=95
