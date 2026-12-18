# RE-010 #3924 · LinkStakingUser entry wrappers at 0x54f56c0 and 0x552bfd0

Component action-dispatch. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ba7c4626f7. Static ELF virtual addresses with exclusive ends.

## Finding

LLVM's minimum tail merge size is sufficient to reproduce the three
conditional branch pairs that remained inverted in each [action 11
build](../RE-010-node115-action11-branch-layout/README.md). Keep the
same Rust and machine sink setting. Add `-Cllvm-args=--tail-merge-size=2`.
Both complete rustc symbols then match every instruction byte outside
ELF relocation fields, including the local branch displacements. The
original compiler settings are unknown.

| Copy | Router and table | Arm 11 call | Wrapper FDE | Raw equal | Outside fields |
|---|---|---|---|---|---|
| Timed | 0x54a3a00 / 0x92688c | 0x54a3dbc | 0x54f56c0..0x54f5f5e | 2151/2206 | 2138/2138 |
| Recording | 0x54a2f90 / 0x92671c | 0x54a334c | 0x552bfd0..0x552c86e | 2152/2206 | 2138/2138 |

## Evidence

The signed entries at table +44 select 0x54a3dac and 0x54a333c.
Each arm advances R15 by eight and passes RSP, R13, R12, R15 in
RDI, RSI, RDX, RCX. The prior negative build and new build differ
at exactly 19 offsets in each layout. In the new build each test of
EAX is followed by JE to the first offset below and JMP to the second.
Offsets are relative to the corresponding entry.

| Instruction | JE | JMP | Effect of build change |
|---|---|---|---|
| +0x10b | +0x26c | +0x128 | first search exit now taken on zero |
| +0x2fd | +0x33f | +0x314 | second search exit now taken on zero |
| +0x405 | +0x57f | +0x415 | prior key rejection now taken on zero |
| +0x553 | +0x57f | +0x55a | unchanged control |

[census.py](census.py) uses the earlier packet's MIT Rust build
function and rechecks its negative result before applying the flag.
The wrapper models alias and prior key checks, two admission calls and
a mode-dependent request or finalize call. The opaque callees and state
layout assumptions are inherited from that build. A second rustc build
must reproduce the entire symbol and all relocation records.
[bodies.bin](bodies.bin) holds the two unplaced compiler sections.
[census.json](census.json) preserves target bytes, hashes, flags, the
changed offsets, relocation symbols, destinations and unwind data.
Only the numerical .llvm suffix is dropped from recorded symbol names.

Each body has 17 four-byte fields with addend -4. The ten PLT32 calls
include check1 at 0x5551140, check2 at 0x5551540 or 0x5551920, and
request at 0x5611bd0 or 0x5611a20. Each request also occurs in the
corresponding inventory handler. Six GOTPCREL calls include three
memcmp references and finalize through 0x64e7a80 to 0x469fe90. The PC32
reference at +2157 reaches 0x6493b30, the IndexMap map.rs location
762:26. The verifier checks dynamic symbol bindings, relative pointers
and each signed field destination. No vtable edge appears in these bodies.

The CIE, CFA program and LSDA match in both layouts after pointer
resolution. The protected interval [1450,1479) includes the call at
+1474. The pad at +2176 saves the exception and drops through 0x524d480
at +2187. Execution resumes through the unwind PLT at +2195 or reaches
panic_in_cleanup at +2200 if the drop unwinds. All offsets here are decimal.
The verifier rejects a one-bit change at each of the 4412 byte positions,
including every displacement byte, four length changes and six mutations
to the unwind data.

## Nested entry coverage

[entries.py](entries.py) follows both 92-entry tables and checks the
argument moves and E8 targets for all eight arm shapes. It joins the
[inventory](../RE-010-node115-action-entry-inventory/entries.tsv) to
the registered compiler bodies, rechecks each FDE and every stored
relocation destination, and traces all 212 cleanup paths. The [result](entries.log)
covers 184 disjoint FDEs, 380552 bytes, 370328 raw equal and 368032/368032
equal outside 3130 fields. These are 132 distinct compiler body hashes.
Only the two action 11 windows are new.

The other 182 builds reuse the archived frame comparisons for
[180 wrappers](../RE-010-node115-wrapper-unwind/README.md) and
[the oracle pair](../RE-010-node115-nested-group-selection/README.md).
All target records are re-read. Five compiler CFA programs have the
four extra trailing zero bytes documented in wrapper-unwind. The
other 179 agree including padding. No additional helper, data, or
unwind byte credit is claimed.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.12,
Capstone 5, rustc 1.95.0, LLVM 22.1.2 and the existing locked
action-dispatch harness dependencies cached offline. The capture is
only read. The exact build flags are in [offline.log](offline.log).

~~~sh
set -eo pipefail
p=research/work-items/RE-010-node115-link-admission-pair
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
python3 -B "$p/entries.py" | diff -u "$p/entries.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_action_dispatch_action11_branch_layout_115 tests.test_action_dispatch_timed_recording_wrappers_wave6_115 tests.test_action_entry_inventory_115 tests.test_unwind_comparison_115
python3 -B tools/byte_window_overlaps.py
~~~

The denominator covers nested entry wrappers only. Full dispatch
ownership, linked placement, callee semantics, data provenance and
whole-ELF identity remain open. No gate change. Next compare the
request continuations at 0x5611bd0 and 0x5611a20 against their central
peer at 0x2c78640.
