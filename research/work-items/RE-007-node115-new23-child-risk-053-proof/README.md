# RE-007 #3916 · Single-user deficit selection in node #115

Risk, worker new23-child-risk-053. Linux x86-64, ELF virtual addresses.
Target `artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `ad6844e07f14ab6dfd197ca8284240c0fc5a440e`. No external reference
revision. This packet adds an independent MIT Rust consumer, linked test,
static verifier, raw log and manifest. No shared edits or registration.

What does the third known caller do with a user's deficits? The
[consume packet](../RE-007-node115-risk-deficit-consume/README.md) identifies
the edge. [Part 54](../RE-007-node115-part-risk-54-proof/README.md) studied
the grouped fold. The [notional consumer](../RE-007-node115-notional-consumer/README.md)
starts later in this same FDE at 0x4474a92. Here the question is which
deficit lets the caller proceed and what a failed search returns.

## Evidence

Change types: non-ui

Proof of change: The seed catalogue has no inferred seeds. The current risk
windows at 0x3914420 and 0x3beb390 have 31/595 and 52/880 raw differing
bytes respectively, all in registered relocation fields. The verifier checks
their target body hashes and reports those catalogue counts. It decodes the
three known direct edges within their respective FDEs. No registered window
overlaps 0x4473d10..0x44770e5 on this base. The new check covers two connected
ranges of that caller, 0x4473d10..0x4473e35 and 0x4474598..0x4474615
(418 bytes total, exclusive ends). These are semantic evidence for the
coordinator, with zero new byte credit. No operand masking or placement.

### Observations

* The caller saves incoming RCX and R8 at stack +0x1a0 and +0xf8. It passes
  a 20-byte copy of incoming RDX to 0x4716be0 with incoming RSI +0x60.
  On the fallthrough at 0x4473d86 a null return selects 0x64fda80.
  The call at 0x4473dc4 passes that selected pointer in RSI, original
  RDX, ECX=3, incoming RSI +0x148 in R9, and destination stack +0x50.
* The producer saves RDI at +0x78 and returns three words through it.
  The stores at 0x3beb4a2 and 0x3beb58d use 48-byte indexing with first
  words 0 and 1. Only the latter path writes the asset word at +8.
  The caller reads pointer and length at stack +0x58 and +0x60.
* Zero length goes straight to 0x44745b4. Otherwise the byte limit is
  length times 16 times 3. For saved RCX zero the loop at 0x44745a0
  accepts first word zero without inspecting +8. For nonzero RCX the loop
  at 0x4473e0d skips zero tags and requires full 64-bit equality at +8
  with saved R8. Both advance by 48 on rejection. Neither tests value
  or user in a row. A hit joins 0x4473e1b and continues at 0x4473e35.
* Both exits conditionally call through 0x64df4a0 with the pointer,
  first vector word times 48 and zero. The ELF R_X86_64_RELATIVE addend
  resolves to 0x635de30. On exhaustion the path at 0x44745ce writes
  little-endian u16 0x21 at output +0, original user bytes at +2..+22,
  saved RCX at +24 and saved R8 at +32, then returns the output pointer.
  Bytes +22..+24 are untouched even for an empty result.

### Interpretation and limits

The existing `state` package includes `am.rs` by path. Its `Deficit.asset`
models None as cross and Some as isolated. Its margin enum assigns 3 to
Backstop. This supports a backstop membership check before further processing.
The cleanup resembles vector release. No error enum name, full account layout,
cap argument (R8 is caller-saved across the lookup), initialization branch
0x4474829, cleanup internals or hit continuation semantics are claimed.

The Rust function borrows the produced rows and returns a local hit flag.
It preserves the raw selector payload even for a cross miss, without assigning
that word a meaning. The compiled excerpt is 129 bytes with zero code
relocations or calls. It compares a 32-bit tag to one where the target
tests a 64-bit word against zero. The interpretation covers valid 0/1
producer tags only. No ABI, extent, whole-function or node equivalence.
Next trace the hit continuation and its separate empty-list branch.

Test results: On the source base above, `make doctor` passed. `make verify`
passed imports then failed on an unrelated packet digest for
`src/evm-rpc/src/handlers.rs`. Before Boat refreshed from
`989d665b6bf56d0d1cff0bdaa12b744fb720b766`, the same check stopped at
`src/node115-frame-stream/src/lib.rs`. The packet replay is independent.
No captured code is executed. The verifier reads CIE/FDE records directly
and checks the index, Capstone x86-64 operands and local branch destinations.
It rejects a truncated cross backedge and a zeroed relocation addend.
It builds `src/node115-risk-deficit-scan/state/lib.rs` directly as an rlib
with rustc +1.95.0 -O --edition=2021, then builds the excerpt and test with
--extern state. The test uses the real margin_deficits method for empty,
cross, isolated and mixed results, each with three queries including
asset zero versus 2^32. Only independent Rust runs.

Runtime logs: [offline.log](offline.log) records the selected original bytes,
ELF binding, tool versions, controls, object hex and test result. Replay
from repository root with the existing #115 FDE index and catalogue.

```sh
set -e
p=research/work-items/RE-007-node115-new23-child-risk-053-proof
python3 "$p/verify.py" > work/053-replay.log
cmp "$p/offline.log" work/053-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
