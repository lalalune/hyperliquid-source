# RE-006 i3915 — compiled wide TWAP detail and dependency edges

Orderbook, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision bebb19f7cfa51d1d0fb3da75f12efffed7ac5dab.
Before this experiment wide-detail compared two target FDEs. This adds an
independent full Rust writer and compares its relocatable code to one FDE.

## Reproduce at repository root

```bash
d=research/work-items/RE-006-node115-twap-advance-source/wide-writer
python3 "$d/compare.py" work/i3915-writer >work/writer.log
diff -u "$d/comparison.log" work/writer.log
diff -u "$d/candidate.json" work/i3915-writer/candidate.json
sha256sum --quiet -c "$d/MANIFEST.sha256"
```

## Evidence

Change types: non-ui

Test results: two identical rustc 1.95.0 objects, edition 2021, -O,
overflow checks enabled. Test build uses separate Rust providers and
checks the four name routes, field projections, price borrow, missing
token, pair bounds, zero bypass and seven releases including unwind.
The test fixture is derived from wide-detail and the stores in the FDE.

Runtime logs: comparison.log includes static #115 disassembly, the caller
at 0x5a10c62, compiler output, provider versions, relative relocations,
31 changed operand comparisons (ten call opcodes, twenty constant uses
and one immediate name) and three compiler digest controls. No captured
execution. The checker requires ordinary Python assertions enabled.

Proof of change: candidate.json contains compiler-only hex with 36 actual
object relocation offsets and explicit addends. Source hash covers writer.rs
alone, cases.rs is excluded from the measured build. ELF VA
0x5182640..0x5182b58 is a complete 1304-byte FDE. Initial exploratory
tuple return emitted 1155 bytes and used registers for the resolver result.
The output pointer, early order snapshot, explicit allocation contract,
shared absent-token failure and range-checked milliseconds yield 1304.
Only 168 positions match raw. One unmatched body, zero raw-equal, no
normalization. Controller candidate for comparison only, no exact gate.

## Dependencies and limits

The ten call roles agree at the operation level. The resolver is external
at 0x3c087b0. Its contract initializes byte 8 and initializes the first
word for sides 0 and 1. Allocation and release require compatible global
allocation for formatted names. The target uses jemalloc. Calls have
different offsets and cold ordering. At 0x5182b32 the target passes
alignment 1 and size 9 to raw_vec::handle_error. Its nonzero branch at
0x141e26b reaches handle_alloc_error via 0x64df490. The candidate calls
the latter directly with the same arguments. Unwind is an external PLT
edge. The registry checks authenticate target helpers only.

The repeated scale table, conversion constants, format bytes and characters
match the target data. The fixed name uses two immediate values in Rust
and two RIP loads in #115. Panic locations remain unmatched. No linked
placement, native lookup rebuild, unwind metadata or whole-node claim.
Next isolate the resolver result lifetime and pair reload across the
formatting call, where the candidate retains a different stack layout.
