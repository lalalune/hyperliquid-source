#!/bin/bash
# Deliberate faults in src/exchange/src/spot_modify.rs; each must fail
# modify_spot_limit_prints_the_target_lines. The file is restored after each.
F=src/exchange/src/spot_modify.rs
mkdir -p work/i3915; cp $F work/i3915/spot_modify.rs.keep
run() {
  echo "== fault: $1"
  python3 - "$2" "$3" <<'PY'
import sys; f="src/exchange/src/spot_modify.rs"; s=open(f).read(); a,b=sys.argv[1],sys.argv[2]
assert s.count(a)==1, a; open(f,"w").write(s.replace(a,b))
PY
  CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test spot_modify_call_115 2>&1 | grep -E "operations\]? differ|of [0-9]+ differ|test result" | sed 's/^ *//' | cut -c1-120
  cp work/i3915/spot_modify.rs.keep $F
}
run "GTC kept instead of becoming ALO" "PreparedType::Limit(ALO | GTC) => PreparedType::Limit(ALO)," "PreparedType::Limit(t @ (ALO | GTC)) => PreparedType::Limit(t),"
run "owner not checked for an order ID" "book.get_order(oid).filter(|o| o.user == *user)" "book.get_order(oid)"
run "side not compared" "old.side != order.side || " ""
run "journal not settled (no entry notionals)" "self.settle_spot_events(accounts, &mut placement, 0, sink)" "Ok::<(), OrderError>(())"
run "removal skipped" "self.cancel_spot_order(accounts, request, context.now, sink)" "Ok::<(), OrderError>(())"
run "0xc8 placement error not wrapped as 0x3d" "Err(error) if error.status() == Some(MARKET) =>" "Err(error) if false =>"
echo "== restored"; CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test spot_modify_call_115 2>&1 | grep -E "test result"
