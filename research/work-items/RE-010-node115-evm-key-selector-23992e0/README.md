RE-010 · EVM key selector 0x23992e0 and twins 0x58c1900 / 0x58c1ac0 (PARTIAL)
==============================================================================

Component `action-dispatch` (#3924). Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are linked VAs. Static analysis only; no captured program ran.

Result: **partial, narrows**. One rustc 1.95.0 rebuild of `main.rs` + `ext.rs`
has the same size (438 B) and the same instruction count (109) as all three
FDEs; after masking only relocation-dependent operands, 95/109 instructions
of 0x23992e0 and 0x58c1900 and 93/109 of 0x58c1ac0 are equal (`offline.log`).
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

1. Both length checks: target `cmp len,0x65; jb ok` with the error block as
   fall-through; rebuild `cmp len,0x64; jbe ok`. Spellings tried in scratch
   (not replayed): `> 100`, `>= 101`, `<= 100`, `!(<= 100)`, `!(< 101)`,
   `match` ranges, `contains`, `then_some`, `saturating_sub`, value-carrying
   validator; all give 0x64 or move the error block out of line. A
   `cold_path()` in the Ok branch gives `0x65/jb` but breaks the rest, so the
   target branch is likely weighted or built differently; open.
2. r14/r15 swapped for the name pointer and context.
3. `lea rdi,[r12+8]` scheduled before rather than after the iterator stores.
4. Store order in the shared 0x107/0x108 block.

Unknowns: real names, the Error type, why there are three copies, the
callers, unwind/CFI bytes. No gate change.

Replay: `python3 -B research/work-items/RE-010-node115-evm-key-selector-23992e0/probe.py -v`
