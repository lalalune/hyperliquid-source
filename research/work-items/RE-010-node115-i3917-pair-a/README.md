# RE-010 #3917 · Deposit event removal on the bridge statistics path

Component `bridge`, Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base `c46f43fc0e5afb0a7209083e0039c82aabd73194`.
This packet alone is in scope. Static comparison, no gate or registry edits.
Classify the new body as a **rust-alloc dependency** used by bridge.

## Evidence

Change types: non-ui

Proof of change: The [wave 5 caller](../RE-011-i3917-bridge-fde-wave5/comparison.json)
left three PLT32 fields open. Its key was a layout stand-in. [probe.rs](probe.rs)
specializes Rust 1.95.0 BTreeMap removal with a six-tag event key and nested
[SmallMap](../../../src/bridge/src/small_map.rs) voter groups. The first row
below is a new complete comparison. The second reuses the prior compiler body
with five fields already placed. All addresses are half-open ELF VAs in
`.text` (file offset = VA minus 0x1000).

| Window | Before placement | Equal outside pending fields | After placement |
| --- | ---: | ---: | ---: |
| 0x51d53b0..0x51d5693 | 691/739 | 691/691 | 739/739 |
| 0x4de0010..0x4de02c3 | 682/691 | 679/679 | 691/691 |

The sole new FDE qualifies after relocation. It has 48 raw differences
before placement and zero afterwards. No new first-party bytes. [take.bin](take.bin) is the placed compiler output.
[records.json](records.json) preserves unplaced bytes, raw difference offsets,
all fields, destinations, object hashes, FDE/CIE bytes, xrefs and the failed
build variant. The comparison checks every byte after placement without masks.

Test results: [validation.log](validation.log) records the offline commands,
two matching object sets, three tests and corruption controls. The base
registry (inline plus 911 shards read separately) had no overlap with the
739 bytes. The base bridge table has 323 windows and 327,626 bytes.
A read-only follow-up checked all 28 changed registry files through local
main `ed300395993bbb18887bea786d1f6ae8c5af5028` with the same intersection
test. No overlap. Its table has 326 windows and 348,711 bytes, and the
caller still shows 682/691. No live PR lookup or submission.

Runtime logs: [validation.log](validation.log) is a static replay plus the
authored Rust tests. No captured binary or allocator shim was executed.

## Observations

The [statistics paths](../RE-011-i3917-bridge-stats-search/README.md) call
0x53758a0 at 0x5afef73 and 0x5aff943. The call at 0x53758c3 reaches
0x4de0010. NEG/JNO at 0x4de002d selects the flat branch. The tree branch
passes map +8 in RSI, calls at 0x4de004c and compares the length to 32
at 0x4de005b. The retained caller's three unplaced fields resolve as follows.

| Call | Field offset | Destination and independent evidence |
| --- | ---: | --- |
| 0x4de004c | 61 | 0x51d53b0 is the unique fully placed Rust match among 23 indexed 739-byte FDEs |
| 0x4de00d0 | 193 | 0x57facc0, [wave 1](../RE-011-i3917-bridge-fde-wave1/) deque binary search |
| 0x4de01b6 | 423 | 0x524c240, [tree drop](../RE-008-alt-global-votes/) with a call at 0x524c2d4 to the same value destructor |

The verifier selects the tree match without using the caller displacement.
It decodes actual FDE sizes and CIE encodings, checks complete disassembly
and direct branch boundaries for the two rows, and compares the compiler
exception table to all 36 bytes at 0x3958e4. Xrefs are focused, not exhaustive.

In the tree search, the 64-byte stride and comparisons at offsets 0, 8,
56, 16 and finally 24 (32-byte memcmp) establish an ordering distinct
from memory order. At 0x51d553a the tracking helper receives a handle.
The 136-byte copy precedes the length decrement at 0x51d5555. A miss
returns tag 2. On cleanup 0x51d5678 forms RSP +0x140, skipping the
64-byte key in the pair at +0x100.

## Implementation and comparison

Every new field is a four-byte ELF RELA with addend -4. The verifier writes
`destination - 4 - (start + offset)` into zero compiler placeholders.
Only those fields are excluded from the fixed-byte diagnostics.

* PLT32 uses the registered 0x4d36080 tracking specialization, 0x51ba1d0
  value drop witnessed independently by the tree drop, and the
  `_Unwind_Resume` PLT slot computed from .rela.plt.
* GOTPCREL uses the unique memcmp and memcpy GLOB_DAT slots and unique
  RELATIVE slots for sdallocx, unwrap_failed, panic and panic_in_cleanup
  (registered VAs 0x635de30, 0x1680c10, 0x1680e60 and 0x1680cab).
* PC32 uses three LEAs in the separate removal at 0x51d5130. Both source
  Location file relocations, lengths, lines and columns match the target
  (entry.rs line 614 column 42, node.rs line 618 column 9), as does the
  33-byte height assertion. Addresses and bytes are in the records.

The same build identifies remove_kv_tracking (925 bytes, four fields placed),
remove_leaf_kv at 0x4d1f5f0 (3,257 fixed bytes, 32 fields) and value drop
(262 fixed bytes, ten fields). These three previously registered helpers
supply supporting evidence only. No transitive placement claim.

The seed catalogue has no inferred address candidates. The interpretation of field names and voter groups follows the
[deposit report model](../RE-011-i3917-bridge-deposit-report/) and the
[event decoder](../../../src/node115-bridge-event-name-decoder/src/lib.rs).
Types are representative. No proof of original names or build flags.
With only the removal function retained, rustc selected pair cleanup
(RSP +0x100) and missed fixed byte +716. Keeping the standalone value drop
available reproduces value cleanup. Both compilations are replayed.
Across the two rows the verifier rejects 1,370 fixed-byte bit flips,
15 omissions, 30 destination shifts, shifted starts and truncations.
Tests check field offsets, empty and repeated misses, ordering ties,
maximum integers and a 257-entry drain. Tests use the system allocator.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Python 3.14.10 and Capstone 5.0.7. No Cargo dependencies or lockfile.
[verify.py](verify.py) invokes rustc serially, edition 2021, opt-level 3,
overflow checks, ThinLTO, two codegen units, object emission only.
The [allocator support rlib](../RE-010-i3917-bridge-rebuild-word-collector/allocator.rs)
provides external declarations. Scratch stays in the assigned ignored path.

```sh
p=research/work-items/RE-010-node115-i3917-pair-a
w=work/i3917-pair-a
mkdir -p "$w"
export TMPDIR="$PWD/$w"
sha256sum artifacts/node/115/hl-node
rustfmt +1.95.0 --edition 2021 --check --config skip_children=true "$p/probe.rs"
rustc +1.95.0 --edition=2021 --test "$p/probe.rs" -o "$w/test"
"$w/test" --test-threads=1
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

No complete bridge denominator, runtime equivalence, dynamic loader,
full unwind, vtable, global data or whole-ELF proof. The caller relies
on the earlier five placements. The coordinator owns repository checks.
Next compare the enclosing 0x53758a0 signer extraction after removal,
including both report searches and the transition to 0x5b75fb0.
