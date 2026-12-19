#!/bin/bash
# Deliberate faults in src/exchange/src/perp_modify.rs; each must fail
# rust_modify_matches_target_call_for_call. The file is restored after each.
F=src/exchange/src/perp_modify.rs
cp $F work/i3915/perp_modify.rs.keep
run() {
  echo "== fault: $1"
  python3 - "$2" "$3" <<'PY'
import sys; f="src/exchange/src/perp_modify.rs"; s=open(f).read(); a,b=sys.argv[1],sys.argv[2]
assert s.count(a)==1, a; open(f,"w").write(s.replace(a,b))
PY
  CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test whole_call_115 rust_modify 2>&1 | grep -E "operations differ|test result" | sed 's/^ *//'
  cp work/i3915/perp_modify.rs.keep $F
}
run "GTC kept instead of becoming ALO" "PreparedType::Limit(ALO | GTC) => PreparedType::Limit(ALO)," "PreparedType::Limit(t @ (ALO | GTC)) => PreparedType::Limit(t),"
run "owner not checked for an order ID" "book.get_order(oid).filter(|o| o.user == *user)" "book.get_order(oid)"
run "side not compared" "old.side != order.side || " ""
run "0xc8 placement error not wrapped as 0x3d" "if error.status() == Some(MARKET) {" "if false {"
run "a failed placement reported as 0x3c" "let placed = self.execute_perp_limit(&request, inputs, execution, sink, report);" "let placed = self.execute_perp_limit(&request, inputs, execution, sink, report); if !matches!(placed, Ok(PerpInsertion::Ready(_))) { return Err(PerpModifyError::NotAllowed); }"
echo "== restored"; CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test whole_call_115 2>&1 | grep -E "test result"
