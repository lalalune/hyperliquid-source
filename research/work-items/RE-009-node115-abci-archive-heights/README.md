# RE-009 #3923 · ABCI checkpoint selection and archive member names

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 99ca2fd252. All addresses below are ELF virtual addresses.
Static comparisons and synthetic Rust tests only.

## Evidence

The [intersection study](../RE-001-node115-evm-archive-checkpoint-intersection/)
established the decimal relation from disassembly. The
[archive command](../RE-009-node115-daily-archive-tar-command/) consumes
the strings. This packet tests whether a single Rust record layout,
filter and map explain both ends and the intervening collector.

* At 0x38c432a the archive owner scales the count by 32. The call at
  0x38c4361 passes the destination at rsp+0x138 to 0x3d71420. That
  collector calls the same predicate at 0x3d7146b and 0x3d7150d.
* The predicate loads through rsi at 0x38dddbe, then reads +24 as a
  u64. At 0x38dde71 and 0x38dde8e two loads through the closure
  argument precede the tree lookup. The comparison at 0x38ddf41 uses
  memcmp on the shorter length with length difference breaking ties.
* The owner loads the resulting length at rsp+0x148 and data at
  rsp+0x140. At 0x38c47e5 it forms the end pointer using eight bytes
  per entry. The call at 0x38c4819 supplies that range to 0x37c0160.
  At 0x37c01db each pointer leads to the same +24 input. Output advances
  by 24 bytes per string. The cleanup at 0x37c032a restores the number
  of initialized strings on the unwind path from allocation failure.

[probe.rs](probe.rs) uses a borrowed BTreeSet of strings, a filter on a
slice of 32-byte records, and a map on the resulting references.
Selection requires the canonical decimal name, preserving input order
and duplicates. Both closures use the same 200-byte sequence of digit
pairs at 0x46ea12. Type names and the original iterator syntax remain
inferences. The first 24 descriptor bytes are opaque.

## Implementation and comparison

Complete indexed FDEs against ET_REL STT_FUNC spans from two fresh
rustc 1.95.0 builds. [Raw bodies](bodies.bin), [relocations, frame
records and differences](census.json), [offline log](offline.log).

| FDE [start, end) | Raw equal | Equal outside RELA | Placed | Same-size FDEs |
| --- | ---: | ---: | ---: | ---: |
| 0x37c0160..0x37c033e | 458/478 | 458/458 | 478 | 51 |
| 0x38dddb0..0x38ddfe6 | 542/566 | 542/542 | 566 | 105 |

Two unique relocation-qualified matches, zero raw-equal or unmatched
bodies in this pair. The ABCI shard records only these archive-specific
closures in their iterator specializations. The collector 0x3d71420
(416/416 outside RELA) and its reserve and grow helpers 0x43bd910 and
0x43bd550 are same-build checks outside the lane. No credit for those
or any repeated bodies.

[verify.py](verify.py) reads four-byte PC32, GOTPCREL and PLT32 fields
with addend -4, binds the shared compiler data symbol, allocator slots,
dynamic imports and direct calls, then checks every placed byte.
All CFI programs and LSDAs agree. Rust personality at 0x5cad7b0 remains
an address binding hypothesis. Corrupting each destination changes its
decoded address even when the masked comparison passes. Opcode and
short-frame mutations fail. Moving height to +0 retains both extents
but misses 20 and 33 unmasked bytes respectively. Synthetic cases cover
empty sets, exact spelling, decimal boundaries, u64::MAX and duplicate
references.

## Reproduce

From repository root on Linux x86-64 with the locked
[wrapped action harness](../RE-010-node115-wrapped-action-caller/harness/)
cached. The harness supplies jemalloc. The script uses three Cargo jobs,
ThinLTO, 16 codegen units and checked overflow. Emitting the linked
probe alongside the objects enables inlining from core. Only the
synthetic test builds run. Use `--write` to regenerate the two raw files.

~~~sh
d=research/work-items/RE-009-node115-abci-archive-heights
bash "$d/run.sh"
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/register.sh"
make catalogue
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
~~~

Allocator internals, runtime import implementations, full archive
owner, sorting, publication and component identity remain open.
No gate change. Next compare the owner's incoming sorted range and
the branch at 0x38c4ed0.
