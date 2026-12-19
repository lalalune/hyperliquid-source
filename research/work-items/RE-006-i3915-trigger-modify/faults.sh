#!/bin/bash
# Deliberate faults in the trigger-order Rust; each must fail
# rust_trigger_modify_matches_target_call_for_call. Each file is restored.
mkdir -p work/i3915
run() {
  echo "== fault: $1 ($2)"
  cp "$2" work/i3915/fault.keep
  python3 - "$2" "$3" "$4" <<"PY"
import sys; f,a,b=sys.argv[1:]; s=open(f).read()
assert s.count(a)==1, a; open(f,"w").write(s.replace(a,b))
PY
  CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test whole_call_115 rust_trigger 2>&1 | grep -E "operations differ|test result" | sed "s/^ *//"
  cp work/i3915/fault.keep "$2"
}
M=src/exchange/src/perp_modify.rs
S=src/exchange/src/perp_trigger_store.rs
run "limit and trigger orders replace each other without always" $M "_ => return Err(PerpModifyError::NotAllowed)," "(_, other) => other,"
run "stored orders not looked up" $M "let stored = oid.and_then(|oid| self.perp_stored_order(order.asset, user, oid));" "let stored: Option<&crate::perp_trigger_cleanup::PerpStoredOrder> = None;"
run "client-ID tracker not pointed at a stored order" $S ".track_cloid(user, cloid, oid);" ";"
run "client-ID entry removed even when it names a newer order" $S "book.untrack_cloid(*user, cloid, oid);" "book.set_cloid_entry(*user, cloid, None);"
run "open-order cap not checked" $S "if !self.open_orders.allows_rest(user, order.reduce_only) {" "if false {"
run "a refused trigger order keeps its ID" $S "return Err(order.asset.rejection((1 << 63) | OPEN_ORDER_CAP));" "{ self.next_order_id = oid; return Err(order.asset.rejection((1 << 63) | OPEN_ORDER_CAP)); }"
run "the size option kept for a zero size" $S "unspecified: order.lots == 0," "unspecified: false,"
echo "== restored"; CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test whole_call_115 2>&1 | grep -E "test result"
