# RE-009 · #11359 · Exchange child 36 reserve_accumulators

**Question.** Do the MessagePack field writer and the compact collector agree on
the order and contents of a populated map across ring and tree storage? Can the
field be read back and projected again? Scope is the ABCI child with absent
`last_sample_time`, on Linux x86-64 node #115 only. Target SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** The two paths preserve iteration order. For 16 ascending rows a
linear ring, a wrapping ring and a tree with one separator all produced the same
2,172 named bytes, 903 positional bytes and 783 compact node bytes across the
three layouts. The child digest was
`f94be09b3fdaf101701cf642d88192440ea582137fe65f0371d441e8db8ebef1`.
Both field encodings yielded the same node again through the reader. A reversed
two-row ring changed all four outputs. Reading that wire restored ascending
order, so the next projection matched the sorted tree instead.

**Baseline.** The [slot index](../RE-009-node115-complete-compact-roots/slots.tsv)
covers an empty slot 36. The [ring study](../RE-009-i11359-compact-reserve-accumulators/README.md)
leaves populated trees unsupported. The [prior writer study](../RE-009-node115-abci-high-reserve-accumulators/README.md)
compares compiler output and exercises one-row values. This packet joins the
two iterators on the same images and checks the actual emitted bytes through
field readback. The production compact reader still uses `Reader::records`,
which declines a nonempty tree. Only the probe handles that gap here.

## Reproduce

Initial shared HEAD `e66749bc19166b3e5412517ffb857d91c98f686a` advanced during
work. Tested source and reference revision
`c4db87ea0eec8e557ab3191dcd55b63777366089` includes the
[tracker reader](../RE-012-i11358-state-file-trackers/README.md) from
`ae072488b53`, required for readback. Run at repository root with the hydrated
target, Python 3.14.10, Capstone 5.0.7 and Rust/Cargo 1.95.0.

```sh
p=research/work-items/RE-009-node115-i11359-pair-a
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/check.sh"
```

[check.sh](check.sh) uses the existing locked ABCI library offline with one
build job, then compiles [child.rs](child.rs) twice with the same library
and compares the local executables. Scratch stays in `work/i11359-pair-a`.
[verify.py](verify.py) regenerates and byte-compares the five records.
Optional `python3 -B "$p/verify.py" --scratch` after the build saves regenerated
records in scratch. Registry IDs are a snapshot at the tested revision.

## Evidence

- Change types: non-ui
- Test results: [validation.log](validation.log) records the commands, versions,
  hashes, equal repeat builds, and passing comparisons. Repository-wide checks
  are coordinated separately. Live PR counts were unavailable offline.
- Proof of change: [records.json](records.json) holds full field and compact hex
  for nine distinct outputs and all eight refused values. [comparisons.tsv](comparisons.tsv)
  binds each replay to its descriptor, packed input hash, output hashes and child digest.
- Runtime logs: [offline comparison](validation.log). Only reconstructed Rust and
  local analysis code ran. No target execution, network, keys or chain data.

Observations use original ELF VAs. [sites.tsv](sites.tsv) retains instruction
bytes and focused xrefs. [fde.tsv](fde.tsv) gives file offsets, indexed FDE VAs,
exclusive unwind ends and body hashes for 47 reached writer/collector entries
and ten context entries. [registry.tsv](registry.tsv) checks exact starts,
ends and hashes one shard at a time. 55 of 57 have matching registrations.
The two other starts are 0x2fd7260 and 0x54423c0. No ownership or whole-function
coverage follows from those counts.

| Path | Observed evidence |
| --- | --- |
| Named state | 0x4e4aff1 and 0x4e4b461 store options 00 04 00 01. Compact 0x5481328 (+0x4038) and expanded 0x54822d8 (+0x4ba8) call 0x5676f80. Byte +0xb selects key emission. The tail jump at 0x5676fbc reaches 0x4daa150. |
| Pairs | 0x4daa22b calls 0x52ca490. Its loop uses 80-byte ring rows or calls 0x51362c0 at 0x52ca6a8. Marker 92 precedes the key at 0x531f560 and value at 0x58de5a0. EMA writer 0x4d76e60 tests the date dword and calls 0x52f0080 for nil. |
| Compact | 0x4e34ffc and 0x54427a5 bind +0x4038 and descriptor 0x64a85c0. Relative entries +24 and +32 select 0x430a330 and 0x430a2d0. The former jumps to 0x3c69bc0, calling 0x37c5760 at 0x3c69df5 and runner 0x41adc70 at 0x3c69ec0. |
| Tree | Both iterators load parent at 0, edge/length at +0x378/+0x37a and children at +0x380. Address calculations at 0x5136481 and 0x37c5921 give keys at +8+8i and values at +0x60+72i. This differs from the default stride-80 layout in trees.rs. |
| Readback | In 0x2fd7260 table 0x655820 selects arm 0x2fd7d86. Call 0x2fd7dac reaches 0x3302c50. Reuse its stored +0x3c0 ring with only the pointer rebased. |

## Implementation and comparison

Independent MIT Rust fixture writer and column model reuse `trees::visit_slots`,
`ring_visit_indices`, ABCI encoding and `Trackers::set`. Fixture transport to Rust
is the 32-byte descriptor followed by (LE64 address, LE64 size, allocation bytes)
for each block. The inferred row order is key, three binary64 EMA fields,
sample count, optional clock, spot, order_ntl and max_px. Row offsets 44..56
are inactive with a zero date and excluded only from the stored-row check.
No output bytes are masked. The named span includes the field key. Positional
mode changes +0xb to zero as a branch probe. The reader receives each value
under the Exchange map key, without assuming an outer sequence reader.

The target oracle uses `tools/x86_115.py` over ELF data. The field writer runs
from 0x5676f80 with 64 KiB spare capacity. No growth or value helper substitution.
The compact replay reads the collector's leaf buffers using the existing
[P collector](../RE-009-node115-vtg-p-variants/emulate_p.py) with allocation,
free, copy and platform hooks. The independent
[Python fold](../RE-009-node115-hash-signature-tracker-root/reference.py)
encodes and hashes these buffers. The one-entry reader harness models allocation,
libc and error constructors and stops at the field boundary. Its errors are
outcome codes. These are bounded instruction interpretations.

## Results and limitations

- 35/35 comparisons matched both writer spans, complete compact node and digest.
  Counts 0, 1, 6, 11, 15 and 16 each exercise three original layouts and two
  readbacks. Five more cover reverse, sorted, two sorted readbacks and negative
  duration. Empty named hex is `b4726573657276655f616363756d756c61746f727390`.
  The sequence header switches from `9f` to `dc0010`. Cases include all unsigned
  widths through u64::MAX, distinct spot and key, negative zero and dirty padding.
- 14/14 accepted reads agree on values. 8/8 rejections agree on error code for
  truncation, reserved marker, short pair, duplicate key, missing spot, boolean
  clock and both encodings of a negative duration. A synthetic -1.0 decay duration
  passes through both writers but fails on read with `custom:invalid Duration`.
- 6/6 probe-only exclusions cover missing or short nodes, wrong parent, count,
  repeated key and present clock. No native rejection is inferred from these.
- No machine-code equality, helper closure, persisted checkpoint, complete root,
  restart or progress gate is claimed. Next compare populated clocks through
  0x5307510 and compact time visitor 0x3d5e950 on the same tree.
