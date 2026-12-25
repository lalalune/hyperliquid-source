# RE-002 #11364 elf-layout-data w10: unwind records of code twins (340 FDEs, 20 tables, 340 hdr entries)

- Component ID: per record, the owner of the function's registered `.text` window ([summary.json](summary.json))
- Target release and full SHA-256: Linux x86-64 `hl-node` #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation. Part of #11364. No gate is requested. The node is parsed as data and never run.
- Scope included: open `.eh_frame` FDEs, their `.gcc_except_table` tables, and their `.eh_frame_hdr` entries, for
  functions whose registered `.text` window names the same compiled body as a function that already has a
  committed compiled unwind record.
- Scope excluded: every other open FDE, the table header, and any whole-section or whole-ELF claim.

## Question

Many node functions are byte-equal copies of one compiled body. RE-001 #11355 (exact-copy registration) and
the relocation waves register the copies' `.text` windows from the source entry of an already-built window. The
copies' FDEs stayed open. That is because the unwind rebuilds (w3/w4/w6, RE-002 unwind data windows) bound
compiled records only to the functions that had matched windows when they ran. Does each copy's unwind
record equal its twin's compiled record?

## Result

| Section | Records | Windows | Raw-equal bytes | Link-field bytes |
|---|---:|---:|---:|---:|
| `.eh_frame` | 340 | 104 | 8,208 | 2,800 |
| `.gcc_except_table` | 20 | 20 | 711 | 0 |
| `.eh_frame_hdr` | 340 | see [hdr/summary.json](hdr/summary.json) | 2,720 | — |
| **Total** | | | **11,639** | |

304 of the 340 functions are copies of the evm-rpc body at `0x2deb7d0`
(RE-011-i3922-evm-rpc-unwind-data-windows). The others come from five more rebuild packets ([twins.tsv](twins.tsv)).
Left out: 23 pairs whose FDE differs after filling (the copies have another CFA program), 9 whose
table differs, and 11 whose bytes another shard holds.

## Method

[register.py](register.py) reads the committed `records.tsv`, `fde.bin` and `lsda.bin` of each `SOURCE_PACKETS`
packet. It gets back each compiled record (the w3 `compiled_records()` inverse of the link fields). Two functions are
twins when some entry of their `.text` windows' source chains (`source.body_sha256`, then every
`prior_candidate`) has the same body SHA-256 and the windows have the same extent. For each open function with a
twin, the twin's compiled record goes through `lines_for()` of
[RE-002-node115-unwind-data-windows/register.py](../RE-002-node115-unwind-data-windows/register.py), unchanged:
CIE pointer, pc_begin, LSDA pointer and type entries are computed for the open function's place. The filled bytes must
equal the node's bytes. A twin whose exception table another packet registered gives the FDE only, and the
LSDA pointer is named as a link field. [hdr.py](hdr.py) is the w2 `.eh_frame_hdr` method on this packet's
records.

`register.py --check` recomputes every record against the node. It also rebuilds the named source packet's compiled
record and requires it to equal this packet's record. Both windows must still share the body digest.
No code was compiled for this packet, and no node byte is copied.

## Verification

```sh
p=research/work-items/RE-002-i11364-elf-layout-data-w10-twin-unwinds
python3 -O -B $p/register.py --check       # records, twin relation, files, shards and pins
python3 -O -B $p/register.py --self-test   # 9 corruptions rejected (6 record, 3 twin relation)
python3 -O -B $p/hdr.py --check
python3 -O -B $p/hdr.py --self-test        # 7 corruptions rejected
python3 -m unittest tests.test_elf_layout_data_w10_twin_unwinds
```

[offline.log](offline.log): two imports from scratch with identical digests, both checks and self-tests,
`byte_window_overlaps.py` (exit 0) and the unit test.

## Next

Run the import again after the rebuild packets commit more records: new compiled records add new twins.
