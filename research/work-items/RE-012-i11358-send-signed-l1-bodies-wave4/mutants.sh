#!/bin/bash
# Source mutants for RE-012-i11358-send-signed-l1-bodies-wave4; restores the file after each.
F=src/hl-node/src/l1_action_body.rs
cp $F work/l1_action_body.rs.orig
export CARGO_TARGET_DIR=work/target CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0
run() {
  name=$1; shift
  cp work/l1_action_body.rs.orig $F
  python3 -c "
import sys;p='$F';s=open(p).read();a,b=sys.argv[1],sys.argv[2]
assert s.count(a)==1,a;open(p,'w').write(s.replace(a,b))" "$@"
  out=$(cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib -- l1_action_body 2>&1)
  res=$(echo "$out" | grep -E "^test result" | head -1)
  fails=$(echo "$out" | grep -E "^test .* FAILED" | sed 's/^test //; s/ \.\.\. FAILED//' | tr '\n' ' ')
  echo "$name: ${res:-build failed} failed=[$fails]"
}
run M1-profile-validator-signer "                validator: address(&p.validator),
                signer: address(&p.signer)," "                validator: address(&p.signer),
                signer: address(&p.validator),"
run M2-epoch-from-nonce "new_active_epoch: w::types::Epoch(a.new_active_epoch.0)," "new_active_epoch: w::types::Epoch(a.nonce.0),"
run M3-liquidate-user-default "            user: address(&a.user),
            default_liquidator: address(&a.default_liquidator)," "            user: address(&a.default_liquidator),
            default_liquidator: address(&a.user),"
run M4-register-unjailed-from-delegations "            unjailed: *unjailed,
            initial_wei" "            unjailed: profile.0.delegations_disabled,
            initial_wei"
run M5-set-global-px-mark "SetGlobalOracleKindMap((px.as_ref().map(decimal), mark.as_ref().map(decimal)))" "SetGlobalOracleKindMap((mark.as_ref().map(decimal), px.as_ref().map(decimal)))"
run M6-validator-sig-r-s "R_bytes: a.signature.R_bytes, s_bytes: a.signature.s_bytes" "R_bytes: a.signature.s_bytes, s_bytes: a.signature.R_bytes"
run M7-first-slot-as-custom "                r::deploy::FinalizeEvmContractInput::FirstStorageSlot => {
                    w::deploy::FinalizeEvmContractInput::FirstStorageSlot" "                r::deploy::FinalizeEvmContractInput::FirstStorageSlot => {
                    w::deploy::FinalizeEvmContractInput::CustomStorageSlot"
cp work/l1_action_body.rs.orig $F
