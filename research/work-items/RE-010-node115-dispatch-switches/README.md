# RE-010 · The three action switches in Linux x86-64 node #115

The input is `artifacts/node/115/hl-node` (105,896,032 bytes), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses below are linked virtual addresses. The binary was read as data.
Only independently authored Rust test code was executed.

## Question and scope

Which arguments, calls and guard paths does each switch implement, and which
complete functions can be reproduced from the typed Rust implementation?
The code is in `src/action-dispatch/src/dispatch.rs`, exported by `lib.rs`.
The crate takes typed, already decoded actions. Its context implements the
handler and timing interfaces. This packet tests the switches up to those
interfaces. No handler implementation is inferred from a matching call site.

| Switch | Target FDE, end excluded | Relative table | Target bytes | Rust bytes | Result |
| --- | --- | --- | ---: | ---: | --- |
| Central | `0x2bda7c0..0x2bdb225` | `0x609f00` | 2,661 | 2,661 | Relocation-qualified |
| Direct MultiSig | `0x2bdbaa0..0x2bdcb65` | `0x60a360` | 4,293 | 4,173 | Unmatched extent |
| Timed | `0x55f99b0..0x55faa79` | `0x927b08` | 4,297 | 4,177 | Unmatched extent |

Across these three FDEs, 0 are raw-equal, 1 matches only after relocation
normalization and 2 remain unmatched. Within the aligned central window,
2,355 of 2,661 bytes are raw-equal and 2,261 of 2,261 non-relocation bytes
agree. The sole mask covers 100 disjoint four-byte operands from the object
file (97 PLT32, 2 GOTPCREL and 1 PC32), all with addend -4. No relaxation,
padding, truncation or linked byte substitution is used. The verifier checks
all 100 destinations independently, including the table base, clocks, feature
slot, cleanup calls and all 92 handlers. The 92 table offsets relative to the
function start are identical after interpreting the object PC32 addends.

## Binary observations

* The feature ID is 50. Indices 0, 2, 3, 4, 12 and 14 select it via
  `0x501d`. The timed entry also queries it when the supplied force byte
  is nonzero. A false query skips timing. Other paths read clock 1 and
  record the end before the saved start. The skipped nanoseconds sentinel
  is `0x3b9aca00`. The central cleanup calls `0x2c820a0` with the live result.
* Each table has 92 distinct landing sites. The central table calls 92
  distinct functions. Each inner table has 90 distinct callees. Arm 0
  writes success locally. Arm 52 recurses into its own switch. Arms 62
  and 91 reach the same function with loads from +0x28 and +8 respectively.
  The direct entry follows its argument at +0x18. In the timed arm the
  inner pointer is at +0x20 relative to the action tag. Recursion passes a
  fresh zero force byte and the recomputed index.
* Arm 28 has three distinct ABIs. At `0x2bdafce` the central switch reads
  four bytes at +8. Its wrapper zero-extends the low byte at `0x2c12f0c`
  before calling `0x2ceb570`. The direct switch reads only that byte at
  `0x2bdc70c` and calls the same destination. The timed arm at `0x55fa608`
  passes the address at +8 to `0x59da050`. The direct load would be wrong
  if inferred from either of the other switches.
* Both inner switches resolve slots `0x64e7868`, `0x64e6a70` and
  `0x64e7870` to `0x36c8a10`, `0x44d7210` and `0x3c3f420` respectively.
  The records resolve the actual R_X86_64_RELATIVE entries for each call.
  57 direct arms share a call or a slot with their corresponding central
  wrapper. An absent cross-reference means only that the same instruction
  destination was not observed by this test.
* Arm 61 rejects the unsigned word at +0x28 starting at
  `0x0ccc_cccc_cccc_cccc` with `0x154` and retains the amount. Arms 63
  and 64 reject mode 3 with `0x91`. Arm 64 otherwise passes twelve bytes
  `1a 40 f6 00 00 00 00 00 00 00 00 00`, observed at both `0x5ff7b8`
  and `0x924f14`. Arm 75 rejects a clear enable byte with `0x92`.

## Rebuilding and falsification

Run from the repository root with rustc 1.95.0 (LLVM 22.1.2), Python 3.14
and Capstone 5.0.7. The two Rust inputs use only the standard library.
`verify.py` builds `slots.rs` as an rlib, emits a relocatable x86-64
object for `roots.rs`, then builds an independent test executable with
`--test`. Both use edition 2021, optimization level 3 and overflow checks.
The verifier rejects digest drift before any ELF interpretation. It reads
actual .eh_frame bounds and checks complete STT_FUNC section extents.
It compares both 92-entry tables from the earlier router and timed-router
packets with the linked image and follows the direct table independently.

```sh
python3 research/work-items/RE-010-node115-dispatch-switches/verify.py
python3 -m unittest -v tests.test_action_dispatch_switches_115
(cd research/work-items/RE-010-node115-dispatch-switches && sha256sum -c MANIFEST.sha256)
```

`records.json` contains compiler identity, raw differences, symbol bindings,
hashes, file offsets and full operand lists. `rebuilt.hex` concatenates all
three unlinked source bodies. `arms.tsv` gives each linked landing site and
first call, its resolved destination and optional slot, the corresponding
object offsets and method, and the shared wrapper call where observed.
`--write` regenerates these three outputs. The default mode compares them
without writing. The tests corrupt the digest, opcode, table edge and
masked operands, and enforce the direct byte load. The Rust cases cover
every arm, nested timing, vote variants, mode and enable guards, cutoff
neighbors and propagation of a callee error.

## Inferences and remaining gaps

The opaque payload and vote types model the observed 240-byte carrier,
including the low-discriminant niche. Rust's concrete ABI is checked only
for this monomorphization. The result layout, field names and method names
are inferences. Unmodelled fields may be needed inside the delegated calls.
The harness uses distinct opaque callees and a drop hook to preserve call
boundaries. It makes no claim about the internals of those callees.

For the separate argument check the verifier walks each arm until its
first call or the timing epilogue. It follows branch destinations, compares
the preparation instructions and treats the separately checked literal as
a data reference. On arms 41, 47 and 74 the source user copy at stack +0x70
corresponds to target +0xf0. On arm 63 source +0x110 corresponds to target
+0. Those translations apply only to argument inspection. The two unequal
functions receive no aligned comparison or byte credit. Their stack frames
and handling of the returned `0x1a2` discriminator still differ. In
particular, the target repeats checks after arms 61 and 75 where the build
shares one result conversion.

The five core FDEs, 92 wrappers, five admission helpers and three callers
in `RE-010-node115-action-dispatch-closure` remain the wider comparison
scope. This packet covers three switches. It leaves the module identity
gate, downstream handler equivalence, linked data, unwind metadata and
whole-node equivalence open.

## Evidence

Change types: non-ui

Test results: See `validation.txt` for offline output against the working
tree based on `043140db1f03cf49f10d462436a5f385ad28abb3` on Linux x86-64.

Proof of change: Rebuilding the exported Rust switches checks all 276
entries and reproduces the complete central FDE under the recorded mask.
The two negative whole-function comparisons are retained in the registry.

Runtime logs: `validation.txt` records execution of the local verifier and
Rust tests. No captured executable, chain calls or network were used.
