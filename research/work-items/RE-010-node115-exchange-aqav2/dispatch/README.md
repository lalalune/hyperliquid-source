# RE-010 #3924 central authorization of Aqav2 roles

Action-dispatch on Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base dece3afeba9b8cea903fccdb054edf3ba4f3e989.

## Reproduce from root

~~~sh
p=research/work-items/RE-010-node115-exchange-aqav2/dispatch
python3 -B "$p/check.py" | diff - "$p/static.log"
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test handler_admission --test outcome_handlers --test stream_handlers
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Test results: 134 tests passed in after.log. The base needed an offline
  Cargo.lock refresh for bridge's existing node115-staking edge. make verify
  passed. catalogue-check flagged shared README.md. No catalogue edits.
- Proof of change: before.log runs just role_dispatch_precedes_continuation
  on the base with the refreshed lock and that test appended. Token 3 with
  length 3 escaped as Forwarded. It now rejects with 250. The new route
  agrees with 72/72 synthetic inner-handler decisions across both roles,
  all four modes, duplicates, token errors, volume cap and stake boundary.
  24 successes also reject a subsequent role replacement. The withdrawal
  check tests consumption of the new membership with stale count inputs.
- Runtime logs: static.log records ELF VAs, exact FDE hashes, instructions,
  parent verifier anchors and offline x86 interpreter output. No captured
  process ran. Case columns are mode, length, token, role, duplicate, balance,
  scaled volume, outer tag, live error or zero, membership and optional row.
  Mutating role displacement and category independently changed results.

The 0x609f00 table selects 0x2bda85f. The wrapper saves RCX (payload +0
at action +8), RDX (original key) and RSI (exchange). After the 0x1a2
check it copies 16+4 key bytes and calls 0x2962880. The handler checks
the token against +0xb8 before zero, loads role at payload +8, checks
+0x3968, calls 0x2c59480 with category 2 and inserts only on success.
The parent exchange packet established the inner behavior. This change
connects Admission::handle and shares the existing venue stake gate.
AccountState stores only roles since token is invariant. Snapshot category
2 presence also denotes an existing key. The returned error for invalid
decoded role bytes is a Rust input guard outside the valid enum domain.

The interpreter starts at the inner FDE with parent memory and import
models. Wrapper data flow is static. Alias admission, tree layout, full
error bytes and multi-action sequencing lack end-to-end ELF comparison.
No compiled comparison, masks, window registration or gate requested.
Next compare the stake reservation across an actual withdrawal caller.
