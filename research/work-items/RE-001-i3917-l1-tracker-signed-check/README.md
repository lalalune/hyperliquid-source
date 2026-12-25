# RE-001 #3917 · l1 RawSignatureTracker voter membership test (0x3f0ed80, relocation-qualified)

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

One newly registered window, component `l1-shared`: 0x3f0ed80..0x3f0f2e0, 1,376 bytes. It is relocation-qualified,
not raw-equal: 1,362 bytes are raw-equal and all 1,360 bytes outside the 4 relocation fields are equal. The two
direct calls bind the registered `VecDeque::binary_search_by` instance 0x4555910 (492 bytes) and the two GOT loads
resolve to `memcmp` (slot 0x64dfb50, `R_X86_64_GLOB_DAT memcmp`). `verify.py` rebuilds the probe twice offline and
locked, checks the FDE extents and the caller edge, and rejects each of the 1,376 single-byte flips, each omitted
operand and each redirected operand. Commands and output: `offline.log`.

## Source

`probe.rs` uses `SmallMap` from `src/bridge` (the crate the deposit report packet RE-011-i3917-bridge-deposit-report
builds against, same Cargo profile: opt-level 3, overflow checks, 16 codegen units, rlib, rustc's default crate-local ThinLTO):

```rust
pub fn has_signed(t: &UnitTracker, who: &(Option<Address>, Option<Address>)) -> bool {
    let (x, y) = *who;
    x.is_some_and(|a| signers(t).is_some_and(|s| holds(&s.first, &a)))
        || y.is_some_and(|b| signers(t).is_some_and(|s| holds(&s.second, &b)))
}
```

`signers` (marked `#[inline]`) looks up the unit key in `entries: SmallMap<(), UnitEntry>` and then in
`UnitEntry::votes: SmallMap<(), Signers>`. `holds` (`#[inline]`) tests one `SmallMap<Address, ()>`: `binary_search_by`
on the ring, `contains_key` on the tree. Build flags: `-Csave-temps -Cllvm-args=-import-instr-limit=60 --emit=obj`.

## Observations (target)

- The argument in RSI is 42 bytes: tag byte +0x0 with a 20-byte address at +0x1, tag byte +0x15 with a 20-byte address
  at +0x16. The second tag is loaded first (`movzx ebp, [rsi+0x15]`); each address is copied to the stack (rsp+0x20)
  before it is searched.
- RDI is the tracker. Its map at +0x18 uses the capacity niche `i64::MIN` for the tree arm. Neither map level compares
  keys: the ring index comes from a binary search whose comparison folded away (always `Equal`), and the tree arm stops
  at the first key of the first non-empty node. Both are lookups of a unit key. Outer rows are 0x28 bytes (tree values
  from node +0x8, `len` at +0x1c2, edges at +0x1c8); inner rows are 0x40 bytes (`len` at +0x2ca, edges at +0x2d0).
  This is the Entry A layout in `src/bridge/src/sig_trackers_115.rs` (inner `SmallMap<(), (Set1, Set2)>` plus a
  one-byte decided field).
- The first address is searched in the set at inner value +0x0, the second in the set at +0x20. The set trees have
  20-byte keys and unit values (`len` at +0xe6, edges at +0xe8). The result is `true` on the first hit.
- The only call site is 0x3691834 in 0x3691520..0x36920b4. That function also calls the l1-shared RawSignatureTracker
  constructor 0x3f0e380 (`l1_vote_tracker`) and vote accept 0x3f0e460 (RE-001-i3917-bridge-vote-tracker-new,
  RE-001-i3917-bridge-signature-accept). The tracker word at +0x18 is the same map field those packets read.

## Negative results (offline.log, scratch harness that also holds the deposit report function)

Instruction counts are target / probe / equal after masking displacements.
- `if let Some(a) = who.0 { .. }` twice, or with an early `let y = who.1`: 350 / 354 / 137 and 350 / 356 / 140.
- `who.0.is_some_and(..) || who.1.is_some_and(..)` (no copy of the pair): 350 / 347 / 294.
- This source at the default import limit (100) and at 150: 350 / 350 / 324. The only differences are that the first
  ring search receives the original address pointer instead of the stack copy, and RBX/R14 swap roles. At 60, 70 and
  80: 350 / 350 / 348, the remaining two lines being displacement masking. At 0 to 50 the lookups stay out of line.

## Inferences and unknowns

- Inference: the limit stands in for the real unit context. In #115 the ring search 0x4555910 is far from 0x3f0ed80;
  when the probe imports it, LLVM forwards the copied address to the call. The real crate context is unknown.
- Inference: the owner is l1-shared (`l1/src/raw_signature_tracker.rs`), as for 0x3f0e380 and 0x3f0e460, from the
  layout and the shared caller. Not proved: the method name, the meaning of the two address kinds, and the type names
  (`UnitTracker`, `UnitEntry`, `Signers` are probe names).
- The two `f64` fields of the real tracker are not modelled; this function does not read them.
