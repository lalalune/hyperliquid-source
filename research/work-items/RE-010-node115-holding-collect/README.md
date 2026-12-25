RE-010-node115-holding-collect

Node #115 0x235b080 (496 B, FDE extent) is <Vec<(usize, u64)> as SpecFromIterNested>::from_iter for
dexes.iter().filter_map(closure).collect(), where the closure is the dex "holding" test whose
call_mut is 0x2a91740 (registered earlier by RE-004-i3908-b10-cap-count-scan-and-amount, assets).
harness/ is that packet's harness (same Cargo.lock, vendored crates, l1 codegen-units 256, thin LTO,
overflow checks, jemalloc 0.6.0) with one added function, scan::holdings_235b080. verify.py rebuilds it
and compares with the target: equal outside relocation fields (496 B, 470 raw-equal). Owner: component assets (the
closure body is assets code); the function itself is std collect code, so the window carries
dependency rust-alloc. The function-owner table lists crate:rayon (rule callers-dependency: its only
caller 0x24e57b0 is rayon code); that is the caller, not this code.

Observations (from the target)
- The iterator is {slice ptr, end, closure env (16 B)}; elements are 0x510 B (the Dex layout of the
  RE-004 b10 harness, mode byte at +0x509). Each step calls 0x2a91740(&mut out, &&env, elem) and tests
  the Option tag dword at out+0 for 1; Some carries 16 B. First hit: malloc(0x40) (capacity 4, GOT
  0x64df480), then push with RawVecInner::reserve::do_reserve_and_handle 0x231e050 (elem size 16,
  align 8); empty input returns {0, 8, 0}. Calls: 0x2a91740 x2, 0x231e050, GOT malloc / handle_error /
  sdallocx, _Unwind_Resume.
- 0x2a91740 takes a pointer to a pointer to the env: it is <&mut F as FnMut>::call_mut with the closure
  body inlined (FilterMap::next -> find_map(&mut self.f)).

Inferences
- The closure captures (kind: &u8, user: &[u8; 20]) by value (move), in that order.
- Main had this extent as node115-harness-rematch-06-235b080 (foundation, "type not identified, 4 of 7
  references agree, 2 differ"); this packet replaces it with a build whose element type and closure are
  the ones #115 calls.

Negative results (offline.log)
- Free-function form filter_map(move |dex| holding_2a91740(&&captured, dex)) gives a 467-byte from_iter
  (calls through the GOT and rebuilds the env pointer each step): verify.py --forms.
- In this build the closure's own call_mut is 424 B and does not equal 0x2a91740 (423 B); the earlier
  packet's free-function model of 0x2a91740 still equals it. So the callee is not reproduced by the
  same symbol here (verify.py reports it under "callees not reproduced here").

Commands: python3 verify.py --self-test (records against the target, negative controls), --rebuild
(body rebuilt identical), --forms (negative source form), --generate.
