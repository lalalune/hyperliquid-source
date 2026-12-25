#!/bin/bash
# Source mutants for RE-012-i11358-send-signed-l1-bodies-wave5; restores the file after each.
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
run M1-evm-data-dropped "bytes: a.data.0.0.to_vec()," "bytes: Vec::new(),"
run M2-register-spot-swapped "SideMap((token(&tokens.0.0), token(&tokens.0.1)))" "SideMap((token(&tokens.0.1), token(&tokens.0.0)))"
run M3-genesis-flag-forced "no_hyperliquidity: *no_hyperliquidity," "no_hyperliquidity: false,"
run M4-hyperliquidity-px-sz "            start_px: decimal_u(start_px),
            order_sz: decimal_u(order_sz)," "            start_px: decimal_u(order_sz),
            order_sz: decimal_u(start_px),"
run M5-annotation-category-description "                category: unvalidated_string(&annotation.category),
                description: unvalidated_string(&annotation.description)," "                category: unvalidated_string(&annotation.description),
                description: unvalidated_string(&annotation.category),"
run M6-enable-quote-as-disable "R::EnableQuoteToken { token: t } => W::EnableQuoteToken" "R::EnableQuoteToken { token: t } => W::DisableQuoteToken"
run M7-spot-unconverted "        A::SpotDeploy(a) => w::Action::SpotDeploy(spot_deploy(a)),
" ""
run M8-full-name-dropped "            full_name: full_name.as_ref().map(unvalidated_string),
        }," "            full_name: None,
        },"
cp work/l1_action_body.rs.orig $F
