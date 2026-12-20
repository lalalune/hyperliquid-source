# RE-005 #3907 · Which block does each codec selector reach?

Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `c3b74d450ff7914e04eab330cfe0ecfa21f0bbea`. Coordinates
are ELF virtual addresses, with decimal offsets within functions.
All comparisons are static. The capture and the probe programs stay
unexecuted.

A matching function can select the wrong arm if its jump table changes.
Even with the right table, the error message can report a different
allowed range. In the control for 0x2b6aea0, changing the reported maximum
from 6 to 5 leaves all 3,145 unlinked code bytes and seven compiler labels
unchanged. The changed range at 0x451c60 is rejected.

## Scope and result

The [codec inventory](../RE-005-node115-serialization-codec-closure/inventory.tsv)
has 192 serialization owners. The [later TCP writer](../RE-005-i3907-tcp-greeting-writer/)
adds one. [verify.py](verify.py) checks the 193 full FDE ranges (101,677
bytes), decodes every instruction and classifies 35 indirect jumps.
Twenty-five use a RIP-relative base, signed dword load with scale four,
base addition and jump through the result register. Seven are tail jumps
through the deallocation slot. Three formatter tails load a function pointer
at +24. These last ten are listed separately in [records.json](records.json).

| Data | Tables or objects | Entries or uses | Equal bytes | Newly registered |
| --- | ---: | ---: | ---: | ---: |
| DecodeError table at 0x46a86c | 1 | 18 | 72 | 0 |
| Tables in the [first six comparisons](../RE-005-node115-serialization-jump-tables-wave1/) | 6 | 47 | 188 | 188 |
| Other dispatch tables | 18 | 103 | 412 | 412 |
| Other direct .rodata objects of the 24 non-fork dispatchers | 26 | 67 | 441 | 441 |

All 168 cases reach the same 161 distinct blocks in #115 and the
reconstructed functions. This includes shared labels. Cases 2–5 of the
ordered six-arm sizer at 0x2cd6aa0 reach +61. Tags 0, 1, 2, 4 and 6
in the result cleanup at 0x5861e30 all reach +91. Some earlier packets
already checked individual labels. The [fork CGU data](../RE-005-node115-serialization-fork-cgu-data/)
registration covers the first table, so the [new shard](../../data-windows/serialization-dispatch-tables.json)
adds 24 tables and 26 other objects, 1,041 bytes in all. No code window
or component gate changes.

## From rustc sections to placed cells

[objects.py](objects.py) calls 18 build recipes using the original
harness sources and compiler options. For builders that normally discard
their objects, the private Python module uses a managed temporary directory
until the selected sections have been read. A compiler symbol fragment
and its unique table identify each owner. The compiler pass takes no
captured bytes as arguments. The [saved objects](objects.json) index
unmodified compiler text in [owners.bin](owners.bin) and record all
text relocation fields as `[offset, type, addend]`.

1. Require one complete four-byte-aligned, zero-filled input section
   per table. Its text reference is PC32 with addend −4. Each consecutive
   PC32 cell must point back into the very same function section.
   Store `[cell offset, symbol value, addend]` for each entry.
2. Recheck the owner against its full FDE. Across 23,937 text bytes,
   22,216 match unplaced. All 21,937 outside the 500 four-byte compiler
   relocations match. Each placeholder must be zero and correspond to
   a decoded operand. Three RIP operands have addend −5 because
   `shufpd` has a trailing immediate. No code is credited again.
3. Use the matched owner's VA and the base referenced by its #115
   `lea`. For cell offset `p`, symbol value `s` and addend `a`, the
   block offset is `s + a - p`. Require the block to start at a decoded
   instruction of this owner. Emit the signed little-endian difference
   `owner + s + a - (base + p)`. The captured table is read only for
   comparison. Verify the resulting destination in both coordinate systems.
4. Compare every other direct read-only literal reference of the 24
   non-fork owners. Use the ELF symbol size, a whole relocation-free
   input section or the mergeable entry size. Three references resolve
   an external anonymous symbol in another object from the same build.
   Require every use of an address to agree on bytes and length.

[placed.bin](placed.bin) stores the tables in owner order (600 bytes),
then the other objects in address order. These include twelve four-byte
tag constants, seven 16-byte constants and seven strings. Two identical
`AbciStreamGreeting` name strings have distinct addresses. The range
0..=5 at 0x450980 is shared by both greeting readers. The range 0..=6
at 0x451c60 is shared by Msg and GossipRpcResponse.

## Bounds and assumptions

Nine fast and slow integer readers subtract 251 with 32-bit wrap and
use an unsigned comparison with 3. Exactly markers 251–254 reach their
four table entries. Four wire readers compare the decoded u32 with the
last index and branch above it. Their corresponding error-range objects
are also checked. For the six- and nine-arm Rust encoders the sign mask
selects index zero on the ordinary vector arm. The two forward-frame
encoders select index two on the ordinary arm. The boxed encoders and
the DecodeError formatter read a discriminant directly. The batch cleanup
skips its table on success tag 8.

These in-memory cases assume valid Rust values. A case check does not
prove reachability of every arm, the behavior of the block after entry,
or safety for an invalid Rust representation. The table positions are
known link coordinates. Original crate layout, whole-image linking and
indirect calls beyond this inventory remain open.

## Reproduce

From the repository root with Linux x86-64, Python 3.12.3, Capstone
5.0.7, pyelftools 0.33 and rustc 1.95.0 (59807616e, LLVM 22.1.2).
Cache the existing Cargo locks in the fork CGU relocation, peer-entry,
collections monomorph and abci-greeting-decode-from-slice harnesses.
The remaining recipes use rustc directly. The verifier uses the existing
build scripts, writes temporary files below `work/` and caches the two
allocator builds there. `--build --write` was used for the initial capture.

```sh
p=research/work-items/RE-005-i3907-serialization-dispatch-tables
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_NET_OFFLINE=true python3 -B "$p/verify.py" --build
python3 -B "$p/verify.py"
python3 -B tools/run_tests.py tests --only test_serialization_dispatch_tables_115.py
python3 -B research/work-items/RE-005-node115-serialization-data-references/refs.py
```

[Offline results](offline.log) include all entry offsets. Two clean
compiler passes agreed on the sections, cells, companion constants
and placements. The [tests](../../../tests/test_serialization_dispatch_tables_115.py)
change each of the 1,113 measured data bytes, swap two distinct valid
destinations per table, and corrupt the owner, base and cell records.
They also compile both versions of the Msg range control.

The [reference inventory](../RE-005-node115-serialization-data-references/references.tsv)
was refreshed via its own `refs.py --write`. Only 50 `covered_by` cells
changed. Of 113 read-only destinations in that snapshot, 80 now land
in registered windows. The remaining 33 and 13 uncovered .data.rel.ro
objects need separate extent and source evidence.
