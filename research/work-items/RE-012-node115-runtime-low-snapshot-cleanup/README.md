# RE-012 · Cleanup of runtime batches on unwind

Issue #3927, node-runtime. Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit `9228a69fadf2d3badc918016d2f1c26ffce01662`. All addresses
are linked ELF virtual addresses. Analysis was static.

## Evidence

Change types: non-ui

Proof of change: The runtime inventory listed two bracketed 254-byte gaps.
The landing pads in the two [wave 11](../RE-012-i3927-node-runtime-first-party-logic-wave11/)
parents pass the field at +176 to these drops. The three direct calls in
each parent establish which helpers serve normal and exceptional cleanup.
The verifier reads them from #115. No earlier placed body is an input.

| Parent | Record call | Batch call → FDE | Entry call |
| --- | --- | --- | --- |
| 0x2a94460 | 0x2a944ba | 0x2a94536 → 0x2abf7d0 | 0x2a9455f |
| 0x2c82f30 | 0x2c82f8a | 0x2c83006 → 0x2ca35b0 | 0x2c8302f |

The batch drops return on a negative first word. Otherwise they traverse
296-byte elements. A capacity of zero or 0x8000000000000000 at +168 skips
release. Other capacities scale by 32 and use the pointer at +176. The
record at +0 is released next. If that drop unwinds, the loop uses the
60-byte helper at 0x230bbb0 on remaining entries. The helper uses negation
overflow and carry to test the same two cases. All three of its tail
branches reach 0x230af10, the 168-byte recursive record's cleanup.
The [storage model](../../../src/node115-db/src/snapshot.rs) supplies that
type. Its 297-byte drop is compared again as a witness with no new credit.

The optional vector, two empty variants, opaque words and type names in
[probe.rs](probe.rs) are layout inferences. Moving Entries before EmptyA
in the enum and repeating the release build produces 238 bytes instead of
254. The sign branch alone does not determine the original enum definition.
No serialization, application type identity or exclusive ownership is claimed.

Test results: Two fresh offline builds produced identical ELFs. The two
new rust-core windows cover 508 bytes, 452 raw equal and 452/452 equal
outside 14 four-byte operands. At rebase onto 5f0e671e97 the registry
already included node115-xcopy-230bbb0. Entry therefore remains an
independent witness (44/44 outside four fields) with no new credit. Each batch checks GOTPCREL at +47, +164
and +236 for _rjem_sdallocx (0x64df4a0 → 0x635de30) and +250 for
panic_in_cleanup (0x64df4c0 → 0x1680cab). PLT32 at +75, +208 and +244
reaches Record, Entry and _Unwind_Resume (0x63f0a50). Entry has three
PLT32 fields at +15, +21 and +56 and an allocator GOTPCREL at +47.
Both copies have identical destinations. Static relocation types come
from the probe's .rela.text. Node instruction forms, signed displacements,
RELATIVE slots and the PLT jump slot are checked separately using the
[storage ELF reader and bindings](../RE-009-i3910-a-snapshot-vectors/verify.py).
The stripped node lacks the original static RELA table.

Runtime logs: [offline.log](offline.log) and [records.json](records.json)
retain build, comparison and mutation results. [compiled.hex](compiled.hex)
contains unmodified linked Rust bodies. Every byte on each side was
mutated separately. The tests also redirect the unwind call to a different
valid drop that passes a masked comparison. Each pair has identical CFI
after removing terminal zero padding and matching LSDA bytes through
the type table base where present. CIE personality, allocator internals,
caller equivalence and whole-component identity remain open.

## Replay

From the repository root on Linux x86-64 with Python 3.12 and rustc 1.95.0
(edition 2021, opt-level 3, ThinLTO, 16 codegen units, checked overflow,
tikv-jemallocator 0.6.0 and --emit-relocs), run

```sh
p=research/work-items/RE-012-node115-runtime-low-snapshot-cleanup
python3 "$p/verify.py"
python3 -m unittest -v tests.test_node115_runtime_low_snapshot_cleanup
CARGO_HOME=$(mktemp -d) CARGO_TARGET_DIR="$PWD/work/rtA" cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Only the independent unit tests run. The two vendored jemallocator cfg
warnings do not affect the comparisons. No gate change. Next trace the
first 176-byte field of both parent drops to determine its ownership.

## Catalogue blocker on rebase

At 5f0e671e97, even with the new Entry registration omitted, make catalogue
failed with “Overlapping target windows would double count bytes”. The only
collision was 0x231a5e0..0x231a796. The dep-rust-alloc-01 row
node115-i3919-l1map-string-dedup-231a5e0 and node115-xcopy-231a5e0 have
the same component, dependency, interval and both body hashes. The catalogue
cannot generate the runtime totals with that duplicate. Only the former
registry row was removed, preserving both evidence packets, both hash pins
and the exact-copy index. This contributes no new coverage.
