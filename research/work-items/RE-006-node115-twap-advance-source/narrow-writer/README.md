# RE-006 i3915 — narrow TWAP detail ownership and compiled constants

Orderbook Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at d48137c278340a3ddd3ee63130a247cc1d16d168.

## Reproduce at repository root

```bash
set -e
p=research/work-items/RE-006-node115-twap-advance-source/narrow-writer
w=work/i3915nw
bash "$p/run.sh" "$w"
for f in candidate.json trace.log oracle.log; do cmp "$p/$f" "$w/$f"; done
sha256sum --quiet -c "$p/MANIFEST.sha256"
```

Use Python assertions and the recorded rustc 1.95.0 on Linux x86-64.
Two identical objects, edition 2021, -O, one codegen unit, checked overflow.
Standalone MIT Rust reuses wide-writer's order, rounding and output fields.
No Cargo dependency or captured execution.

## Evidence

Change types: non-ui

Runtime logs: oracle.log has full VA disassembly and the start-detail
static oracle replay. trace.log includes compiler disassembly, FDE checks,
target imports and compiler constant hashes. The prior projection returned
a logical detail. writer.rs produces a 120-byte result and owns its
byte string via matching external allocation and release providers.

Proof of change: the call at 0x5a109c2 targets 0x5182b60..0x5183012.
At 0x5182c0e length comes from row +16. Zero selects pointer one.
Otherwise allocate at 0x5182c3b and copy from row +8 at 0x5182c5c
via 0x64df508 (memcpy@GLIBC_2.14). Unwind at 0x5182ff2 skips zero
capacity and releases nonempty storage via 0x64df4a0. The group at
+80 and stride 32 are observed. Vec is an inferred compatible view
for this compiler only. Test providers use Rust's global allocator.
Callers must supply valid allocated rows, compatible providers and
ordinary initialized scalars. No captured memory used.

Test results: 8192 bitwise numeric fixtures with independent name copies,
32 missing group/row masks, empty row and one precision failure after
allocation, 8193 frees. 33 target corruptions rejected. All 17 compiler
numeric references agree by contents and multiplicity with the target,
including three 2048-byte scale references. One changed byte per use
fails equality. Pairing within repeated values is by occurrence only.

## Limits

Initial independent quantity unwraps emitted 1338 bytes. Sharing the
missing quantity exit as seen at 0x5182d0e and checking the price
separately emits 1095 bytes against 1202. candidate.json retains both
full extent identities, compiler hex and all 29 relocations. No mask,
aligned score, exact registration or gate. Branch layout, panic sites,
allocator failure wrapper, imports and unwind remain open. Next bind
the narrow start caller to this writer and test tracker effects.
