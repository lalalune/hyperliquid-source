# RE-009 #3923 · When does the ABCI worker print the applied block height?

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ABCI. Reference 591b08e54d with the tree and program-label packets
in d879fe8862. Static ELF virtual addresses. This extends the
[round return](../RE-009-node115-abci-round-return/README.md),
[tree selector](../RE-009-node115-abci-stage-tree/README.md) and
[signer loop](../RE-009-node115-abci-signer-debit/README.md) into one
compiled caller. No gate or matched window requested.

## Evidence

The worker FDE covers [0x22ed900,0x22ee14d). At +0x11 it saves EDX
at rsp+0x4c. At +0x503 it supplies rsp+0x68 to the producer 0x2c71eb0.
The worker reads the height at state +0x28 **after** the producer
returns. The three live output vectors remain at rsp+0x68 until the
return copy or exceptional cleanup.

At 0x22ede1c the worker multiplies the height by 0x8f5c28f5c28f5c29
modulo 2^64, rotates the product right two bits and compares it unsigned
to 0x28f5c28f5c28f5c. The multiplier is the inverse of 25 modulo 2^64.
Passing the comparison requires the two low product bits to be zero.
The result is then a quotient q at most floor((2^64−1)/100), so the
height equals 100q without overflow. Conversely every such height passes,
including zero.

| Height | Low flag byte | Normal path |
| --- | --- | --- |
| Other than a multiple of 100 | Either | Return the 72 bytes directly |
| Multiple of 100 | Zero | Force the argument cache, return |
| Multiple of 100 | Nonzero | Format and print, force the argument cache, return |

At 0x22ede51 slot 0x64e0990 supplies the UTC value. The formatter uses
the exact 22 bytes at 0x5eadb2, ending in %.3fZ. The load at 0x22edecd
reads pointer and length from the [program label](../RE-009-node115-abci-program-label/README.md)
at 0x64f0190+8. The nested Arguments template at 0x4308c2 prints
`applied block {}` with the saved u64. The outer one at 0x43460d prints
the timestamp, ` WARN >>> `, label, ` @@ `, limited message and two
newlines. Both templates include packed placeholder tags. All three
byte strings match the Rust object, including symbol offsets within
the shared read-only section. Slot 0x64e0ae8 at 0x22edf68 resolves to
0x5c9b830. The object identifies the call as std's print operation.

The subsequent guard at 0x22edf8b checks 0x64f01d8. Its cold path
passes **0x64f01c0**, whose initializer is [0x1568de0](../RE-001-node115-foundation-build-mode/README.md).
Normal return goes straight to 0x22edf95 without consuming that string.
Both guards share the table at 0x63fe250 and location 0x63fe278.
The two cold returns rejoin different sites. In particular, an unwind
during the print skips the argument force. The purpose of forcing without reading remains unknown.

## Implementation and comparison

[worker.rs](worker.rs) uses the existing allocator and opaque error
layout from [types.rs](../RE-009-node115-abci-executed-rows/probe/types.rs)
and [limited writer](../../../src/node115-base/src/limited_display.rs).
Names, Rust ownership, state padding, option and row types are inferred.
The second map models disposal only. Staging, lookup, debit, producer,
both initializers and destruction of opaque values remain external
boundaries. Address roots preserve the out-of-line iterator and call ABIs.
Chrono 0.4.38 comes from the locked node115-base graph.

One complete STT_FUNC against one FDE, **2,143 vs 2,125 bytes**, unmatched.
Zero raw-equal and zero relocation-qualified. Two builds agree. An earlier
2,124-byte experiment had a 104-byte error slot instead of 112 and is
rejected by the layout assertion. The probe saves 0x1c8 stack bytes
against 0x1b8. Selector registers, staging and cleanup differ.

[compiled.json](compiled.json) contains unplaced object text, target hash,
raw diagnostic bytes, both call-site tables, exact input hashes and
the divisor control. Each fields row gives target PC, instruction bytes,
destination, object PC, RELA offset, type, symbol and addend. The 42
ordered object references pair by role with direct or RIP-relative target
instructions. These are destination checks with prior target knowledge.
No relocation mask or placement credit. The indirect lookup itself uses
RBP in the probe and R12 in the target. The 19 call instructions indexed
by the 12 LSDA rows exclude that register call and non-relocated calls.
The target sends tree destruction and the producer to separate entries
at +0x7ac and +0x7b1. The probe shares +0x7be. Both tables distinguish
clock and argument-force failure from print and program-label failure.

The 93 instruction pairs compare target offsets [0x50b,0x676),
[0x67b,0x6d6), [0x6ed,0x773) with object [0x500,0x674),
[0x688,0x6e6), [0x6fd,0x783). The checker maps stack slots, follows
internal branches by paired PC and checks external operands separately.
The omitted release predicate is a real difference. Target TEST/JLE
frees for signed positive capacity. The probe excludes the empty and
signed-minimum words explicitly. These agree on legal capacities plus
the niche and diverge for other high-bit inputs. Transitive code, data,
vtable contents, complete CFI and whole-component identity stay open.

## Where does the print flag come from?

In the [engine](../RE-009-node115-abci-crate-map/README.md) FDE
[0x2d23610,0x2d2561c), entry RSI goes to R12. The store at
0x2d23944 saves it at rsp+0x148. Both reaching definitions of R12
at 0x2d23ada are the same pointer, either directly or via the reload
at 0x2d23ac3. The LEA there adds 0x450. That address goes to
rsp+0x1f0 at 0x2d23b0d and back to RSI at 0x2d242f5. The worker
dereferences this slot at 0x22ed922. After return the caller reads
through the same engine offset and then +0x28 at 0x2d24332.

At 0x2d24240 R13 reloads the engine pointer. Immediately after
0x236eaa0 returns, 0x2d242e3 clears EDX, 0x2d242e5 compares the
**live low dword at engine +0** with 2 and SETE DL supplies the
boolean for 0x2d242fd. The warning at this call site thus requires
that equality and a post-producer height divisible by 100. This is
distinct from the earlier comparison of the full word at 0x2d23750
and the comparison of the saved low dword at 0x2d24302 around the
depth operations. An input word of 0x100000002 distinguishes the
widths. A change from 2 to 3 distinguishes the saved and live tests.
Neither case is asserted to occur with a valid engine.

[handoff.py](handoff.py) decodes 1,580 instructions, retains 1,390
entry-reachable instructions on normal edges and walks predecessors
back to the defining writes. Calls fall through, preserve R12/R13
and may clobber RSI. The check tracks direct RSP-relative writes
overlapping each eight-byte slot and assumes no alias writes or
exceptional reentry. [handoff.json](handoff.json) records the nine
queries, definitions and raw anchors. It does not establish a domain
name for the tag, all possible callers or mutation through callees.

[handoff.rs](handoff.rs) models just the argument preparation with an
opaque pointee. Two builds give the same 24-byte STT_FUNC against the
8,204-byte caller, unmatched. It uses LEA +0x450, XOR EDX, a dword
CMP and SETE DL, then a GOT tail jump in place of the native direct
call with a local return buffer. No mask or byte credit. A u64 field
control requires a wider comparison and 25 bytes. [Offline checks](handoff.log)
include 49 saved/live combinations and six corruption controls.

## Which staging values survive a failure?

[cleanup.py](cleanup.py) inserts just `drop(m);` after the first loop
inside its Some arm. The old probe lets that local fall out of scope.
Both compiled forms are retained. The explicit move into drop reproduces
the second copy from rsp+0x130 to rsp+0xb0 at 0x22edcb6 and the split
between the two landing entries. This is a sufficient source change
for these observations, not evidence that the original used this syntax.

The [second comparison](cleanup.json) covers the same single FDE.
Two builds give 2,135 bytes, 10 longer than the target. Again zero
raw or relocation-qualified matches. Both probes bind the same 42
references. The new check pairs all 24 calls with their LSDA ranges,
including the register call at 0x22edc65 and four frees outside the
ranges. It compares decoded instructions over the entire cleanup tail
[0x22ee073,0x22ee14d) against explicit expectations for each build,
with call operands verified separately. These are static cross-checks,
with no instruction or byte credit.

| Failing operation | Target entry | Object offset | Consequence if cleanup returns |
|---|---|---|---|
| Iterator, lookup or ordinary error disposal | 0x22ee0e1 | +0x7e9 | Drop the active first copy, then the second map if present |
| Debit | 0x22ee0ba | +0x7c1 | Check tag against 418 before joining the first-copy cleanup |
| First tree destruction at 0x22edcf9 | 0x22ee0ac | +0x7b2 | Skip first copy, still check second |
| Second dying_next at 0x22eddf6 | 0x22ee0d8 | +0x7df | Skip second |
| Producer at 0x22ede0b | 0x22ee0b1 | +0x7b7 | Neither staged map remains live |
| Clock or argument cache | 0x22ee099 | +0x79e | Release the round |
| Print or label cache | 0x22ee073 | +0x777 | Check formatter capacity before releasing the round |

Let N be 0x8000000000000001 and A and B the first words at
rsp+0x130 and +0x150. The initial byte at rsp+12 is [A=N]. At the
second map test BPL becomes [B=N]. The first three rows above join
at 0x22ee0ee, which instead sets BPL and clears the first flag.
Thus 0x22ee118 can release the second map only on those early failures
with B unequal to N. On later paths the test either gets skipped or
requires B to be both equal and unequal to N.

Similarly the last call to 0x2301f80 at 0x22ee13a would require both
the first flag and A unequal to N. This excludes a second release of
the staged original on the modeled paths. The earlier call at
0x22ee0e9 uses the active copy at rsp+0x10. The object uses +0x20,
tests a stack byte instead of BPL and reloads A from +0x130 rather
than using the saved word at rsp. The argument assumes intact slots,
the ordinary callee-save convention, and no mutation through aliases.
The 175 combinations in [cleanup.log](cleanup.log) test this algebra
over representative descriptors and nine call-site rows. They do not
establish reachability. Thirteen operand mutations fail the structural
checks. Next isolate the capacity reload across the ring lookup and
the register lifetime of the first word through the cleanup joins.

## Reproduce

Linux x86-64, Python 3.12, Capstone 5.0.7, rustc 1.95.0. From checkout
root with work/ present, run the following offline commands. Initial
capture added --write. Neither captured nor compiled code runs.

~~~sh
D=research/work-items/RE-009-node115-abci-applied-height
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B "$D/verify.py" --target artifacts/node/115/hl-node >work/replay26.log
cmp "$D/offline.log" work/replay26.log
python3 -B "$D/cleanup.py" --target artifacts/node/115/hl-node >work/replay27.log
cmp "$D/cleanup.log" work/replay27.log
python3 -B "$D/handoff.py" --target artifacts/node/115/hl-node >work/handoff27.log
cmp "$D/handoff.log" work/handoff27.log
make verify catalogue-check
~~~

[Offline results](offline.log) include 1,505 algebra cases, a divisor-101
build, seven capacity cases, 42 rejected displacement changes and five
rejected changes to branch, stack or arithmetic operands. These are
static checks. The complete node and its output sink were never invoked.

## Checkout path control

At c8612a6d26, replay in a second checkout failed the literal JSON check.
Nine symbol strings in compiled.json differed. Cargo path dependencies
changed two Chrono symbol hashes and the common anonymous constant prefix.
The full object bytes, LSDA, relocation types, addends, destinations and
templates were unchanged. Both worker comparisons now number compiler
disambiguators by first occurrence for cross-checkout replay. The raw
records and within-checkout double-build requirements are unchanged.
