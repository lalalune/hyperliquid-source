RE-010 · EVM key selector 0x23992e0 and twins 0x58c1900 / 0x58c1ac0 (PARTIAL)
==============================================================================

Component `action-dispatch` (#3924). Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are linked VAs. Static analysis only; no captured program ran.

Result: **partial, narrows**. One rustc 1.95.0 rebuild of `main.rs` + `ext.rs`
has the same size (438 B) and the same instruction count (109) as all three
FDEs; after masking only relocation-dependent operands, 99/109 instructions
of 0x23992e0 and 0x58c1900 and 97/109 of 0x58c1ac0 are equal (`offline.log`,
run 2; run 1 was 95/95/93).
It does **not** match: no window is registered and no byte is credited.

Observations (target, `offline.log` and objdump)
------------------------------------------------

* FDEs 0x23992e0..0x2399496, 0x58c1900..0x58c1ab6, 0x58c1ac0..0x58c1c76.
  0x23992e0 and 0x58c1900 have the same instructions modulo addresses;
  0x58c1ac0 differs only in two context offsets (flag byte +0x4e1c instead
  of +0x42ac, DEX table +0x1330 instead of +0x7c0).
* Argument 1 holds two strings at +0x00 and +0x30. If a length is >= 101 the
  result is u16 tag 0x158 with the string address at +8.
* A context byte (+0x42ac) set gives tag 0x108. Then GOT slot 0x64e50f8
  (token by name; returns a flag/value pair) is called with the first
  string; on failure the name is cloned inline (GOT malloc 0x64df480,
  memcpy 0x64df508, error 0x64df498) into tag 0x107. Tags 0x107/0x108 share
  one store block.
* GOT slot 0x64e5100 (DEX by name) takes (out, context +0x7c0, second string)
  and returns a 0x70-byte result whose Ok niche is 0x1a2; errors are copied
  out whole.
* On success 0x451e890 (the same BTreeSet from_iter that transfers keys use)
  receives 48 bytes: {DEX Option<usize>, tag 2, Token(4) + token index}, and
  the result tag is 0x1a2.

Inferences (rebuild)
--------------------

* The selector is: length check, token lookup helper (flag + lookup with
  `ok_or_else(clone)`), length check, DEX lookup `?`, then a set built from
  `once(Token(token)).chain(once(dex).chain(None).filter_map(Dex))`.
  `chain(None)` reproduces the exhausted-slot tag 2 (a literal `once(None)`
  gives tag 0). Its from_iter instance is a different type from the keys()
  instance, but the two bodies in the rebuilt object are identical, which is
  consistent with one folded copy at 0x451e890; folding is not proven.
* An inline jemalloc-style global allocator (as in the name-clone packets)
  is required for the GOT malloc call shape.

Residual differences (all copies)
---------------------------------

1. Both length checks: FIXED in run 2. The target needs `cmp len,0x65; jb ok`
   with the error block as fall-through. That comes from IR where the error
   block is the first successor of `icmp ugt len, 100` and is placed right
   after the entry block in IR order. `check_len(..)?` and every inline
   spelling from run 1 give either `0x64/jbe` or the error block out of
   line. `let Ok(()) = check_len(&a.x) else { return Err(Error::TooLong(&a.x)); };`
   with `check_len` returning `Err` for `len > 100` gives the target form
   (now in `main.rs`). Scratch-only negatives (not replayed): `if let Err(e)`,
   `match` with either arm order, direct `if !(len <= 100)`, and
   `let true = len <= 100 else`.
2. r14/r15 swapped for the name pointer and context.
3. `lea rdi,[r12+8]` scheduled before rather than after the iterator stores.
4. Store order in the shared 0x107/0x108 block: target ptr@0x10, len@0x18,
   tag@0, cap@8; rebuild tag, cap, ptr, len.

IR diagnostic (run 2, `ir_probe.py`, diagnostic only, no credit)
----------------------------------------------------------------

`ir_probe.py` takes the post-thin-LTO IR of the rebuild (`-Csave-temps`)
and runs `llc-22` on it. Unmodified, llc gives the same bytes as rustc
(`llc bytes == rustc bytes: True`). Two hand edits to the IR then localize
residues 2 to 4:

* `stores`: reorder the four stores of the shared error block to ptr, len,
  tag, cap. This also removes the r14/r15 swap: 108/109 (0x23992e0, 0x58c1900).
* `gep`: move the from_iter out-pointer GEP (sret+8) to the top of its block.
  This fixes only the `lea` placement: 100/109.
* `both`: 109/109 masked instructions for 0x23992e0 and 0x58c1900, 107/109
  for 0x58c1ac0 (its two context offsets).

So the remaining work is source-level only: find a spelling whose IR has
those two orderings. Scratch-only negatives for the store order (not
replayed): `ok_or_else` / `match` / `let-else` helpers, error built in the
caller, `name.clone()` (433 B), `to_string`, `String::from`, `into`, `[..]`,
`&str` parameter, `from_utf8_unchecked(to_vec)`, and a plain 0x1a2-variant
`Error` (u16 tag kept by a 6-byte variant) instead of `repr(u16)`. Negatives
for the GEP: `let keys = ..collect(); Ok(keys)`, `Selection::from_iter`, an
inline `keys2` helper, and a `Scope::Set` wrapper (different layout).
These IR edits are never used for credit.

Unknowns: real names, the Error type, why there are three copies, the
callers, unwind/CFI bytes. No gate change.

Replay: `python3 -B research/work-items/RE-010-node115-evm-key-selector-23992e0/probe.py -v`
Diagnostic: `python3 -B research/work-items/RE-010-node115-evm-key-selector-23992e0/ir_probe.py -v` (needs llc-22, llvm-dis-22)
