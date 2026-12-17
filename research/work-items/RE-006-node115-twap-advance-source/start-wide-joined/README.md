# RE-006 i3915 — wide start calls the Rust detail writer

Orderbook, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base dccc2803aee7da602abb706db02e1ccc40bb8707.

## Reproduce from repository root

```bash
set -e
j=research/work-items/RE-006-node115-twap-advance-source/start-wide-joined
bash "$j/run.sh" work/i3915join/final
for f in trace.log bodies.json; do cmp "$j/$f" "work/i3915join/final/$f"; done
sha256sum --quiet -c "$j/MANIFEST.sha256"
```

Use ordinary Python with assertions. join.py generates joined.rs from
start-stores/start.rs and wide-writer/writer.rs plus layout.rs and millis.rs.
Only compiler output enters the source comparison. No target execution.

## Evidence

Change types: non-ui

Proof of change: the prior matching caller went through boundary_describe.
The joined object has a local function symbol at offset zero in the actual
writer section. Its PLT32 reference at +339 uses addend -4. At ELF VA
0x5a10c62 the observed e8d91977ff selects 0x5182640. Placement arithmetic
reproduces this operand without patching either body. 40 single-bit changes,
the narrow destination and a zero addend fail. No other edge claimed closed.

Runtime logs: trace.log records both FDEs, disassemblies, object digest and
relocations. tests.log records release tests and three intentional
caught panics. Paths redacted, thread ID and times vary. Two identical
objects per build. Changing output directory changed object hash and
objdump annotations, with identical bodies.json across both directories.
Use the exact path above for full trace replay. rustc 1.95.0 edition 2021
-O with one codegen unit, overflow checks on. Wrapping calendar arithmetic
preserves the earlier release semantics with checked price subtraction.
Taking the writer's function pointer through view keeps a general callable
ABI. The initial direct-only build produced 1301 writer bytes, a retained
static pointer gave a 662-byte caller with GOT dispatch.

Test results: 15 tracker tests plus three joined tests. 2,097,152 calendar
controls and frozen packed-date rows. 512 combinations span both pairs,
four side tags, four quantities, two prices and eight durations. Compare
joined event fields and replacement effects against the wide Spot
projection using the prior wide-detail route fixtures. The test providers
count enqueue operations and retain the latest quantity. Pair bounds,
exponent borrow and missing tokens fail before event or tracker change.
Two unwind frees plus 512 event frees. No target runtime.

## Scope

At 0x5a10c14..0x5a10c62 the order is at rsp+32, with milliseconds +40,
zeroes +48/+56, counter +64, due +72 and user +84. Output starts at
rsp+152. Compile-time offsets guard the borrowed input reinterpretation.
Only initialized scalar fields are read. The event release provider owns
the embedded detail once. The allocator and resolver remain external.
Use only with compatible Rust providers and valid tracker storage.

bodies.json contains compiler-only hex for each first-party section.
Both equal their earlier compiler bodies. Start remains 626/661 raw,
with ten call relocations. Writer remains 168/1304 with 36 relocations.
No masks here. This strengthens the existing wide placement candidate,
adds no unique window and closes no gate. Next isolate stack spills
around the resolver at 0x51826da and subsequent pair loads.
