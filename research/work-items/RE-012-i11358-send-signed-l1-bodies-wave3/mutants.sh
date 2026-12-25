#!/bin/bash
# Source mutants for RE-012-i11358-send-signed-l1-bodies-wave3; restores the file after each.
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
run M1-eth-kind "R::Deposit => W::Deposit," "R::Deposit => W::InvalidatedWithdrawal,"
run M2-to-perp "            to_perp: a.to_perp," "            to_perp: false,"
run M3-outcome-venue-dropped "venue_name.0.0.clone()," "String::new(),"
run M4-sig-r-s-swap "r: w::types::U256(s.r.0.0), s: w::types::U256(s.s.0.0)" "r: w::types::U256(s.s.0.0), s: w::types::U256(s.r.0.0)"
run M5-withdrawal-user-destination "                user: address(&a.user),
                destination: address(&a.destination),
                nonce: nonce(&a.nonce)," "                user: address(&a.destination),
                destination: address(&a.user),
                nonce: nonce(&a.nonce),"
run M6-send-asset-dex-swap "            source_dex_or_spot: a.source_dex_or_spot.as_ref().map(index),
            destination_dex_or_spot: a.destination_dex_or_spot.as_ref().map(index)," "            source_dex_or_spot: a.destination_dex_or_spot.as_ref().map(index),
            destination_dex_or_spot: a.source_dex_or_spot.as_ref().map(index),"
cp work/l1_action_body.rs.orig $F
