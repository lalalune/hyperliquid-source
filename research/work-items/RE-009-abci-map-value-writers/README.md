# RE-009 #3923 ABCI snapshot map value writers

**Partial identity evidence** for Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `bba22bb63cb4b1e39516eee1911ce640fd55de4a`. No gate change.

## Evidence

Which five value writers belong to ABCI, and how can we distinguish their row layouts?
All coordinates are original ELF VAs, ends exclusive. Both Exchange writers at
`0x5480950` and `0x5481900` call each parent. The parent conditionally passes the
literal and length to `write_str` at `0x57cf860` before passing the map and serializer
to the value writer. The final row uses a tail jump. See [census.json](census.json)
for the two incoming calls per parent, key VAs, instructions and tree address arithmetic.

| Field | Parent / branch | Writer FDE | Collector / B-tree next | Deque stride / value offset | Tree K / V widths |
|---|---|---|---|---|---|
| token_to_genesis | 0x5aefeb0 / 0x5af0133 | 0x4da94e0..0x4da95c9 | 0x52b0aa0 / 0x5139a50 | 96 / 8 | 8 / 88 |
| token_to_max_supply | 0x5aefeb0 / 0x5af0174 | 0x4da9cc0..0x4da9d9a | 0x52ece40 / 0x51347f0 | 16 / 8 | 8 / 8 |
| validator_to_profile | 0x56751e0 / 0x56753db | 0x4da9f80..0x4daa05b | 0x52be510 / 0x5135280 | 112 / 24 | 20 / 88 |
| code_to_referrer | 0x56795d0 / 0x5679a5f | 0x4daa060..0x4daa149 | 0x52d1910 / 0x51391c0 | 48 / 24 | 24 / 20 |
| reserve_accumulators | 0x5676f80 / 0x5676fbc | 0x4daa150..0x4daa239 | 0x52ca490 / 0x51362c0 | 80 / 8 | 8 / 72 |

Owner note (2026-12-23, abci-lead): the code_to_referrer writer is registered under fees, because its parent 0x56795d0 is the
FeeTracker field writer; token_to_genesis and token_to_max_supply are registered under risk, because their parent 0x5aefeb0 is
the SpotClearinghouse serializer (risk). See RE-001-node115-function-owners/abci_moves.py. The other two stay abci.

The supply FDE ends at the byte after ret, before int3 (218 bytes).
Each writer selects between the sign-bit niche for a tree and the ring representation,
including zero length and a wrap split. It fills nine words at rsp+8..rsp+0x50.
The collector's deque increment and value address independently give the two
deque columns above. Its tree branch calls a distinct iterator next. Evaluating the
leaf address expressions beginning at next+0x1c1 with node base zero and indices
0, 1 and 10 recovers the key and value array element sizes. For profile, for example,
the key address is 0x3d0 + 20i and the value address is 8 + 88i. The two arrays
appear in the opposite order from the deque pair.

## Implementation and comparison

Wave 2 [removed these five](../RE-009-i3923-abci-l1map-serializers-wave2/rule-h-dups.json)
because it reused stub bodies with different destinations. [probe.rs](probe.rs) uses
the independent wave 10 L1Map iterator with serde 1.0.228 and rmp-serde 1.3.0
from the staking wide-row packet lockfile. A second use of each pair iterator keeps
five distinct collect_seq functions out of line. A single use inlined the collectors,
giving unequal lengths 2110, 2116, 2094, 3247 and 4076 in table order.

Two rustc 1.95.0 builds produced identical objects. [bodies.bin](bodies.bin) contains
the five different whole STT_FUNC bodies in table order. Against the five complete
indexed .text FDEs, 0/5 raw-equal, 5/5 relocation-qualified, 0 unmatched.
1,121/1,136 raw bytes agree. The only mask in each body is the object's four-byte
R_X86_64_PLT32 call operand (addend -4). All 1,116 remaining bytes agree.
The checker reads the actual call destination, validates the row geometry and
records the collector hash. The 24-byte CIE and FDE range, augmentation and CFI
bytes match. The CIE pointer and initial PC at FDE offsets 4..12 are layout-dependent
and excluded from that comparison. No LSDA, data or vtable references occur
in these five wrappers. No credit for prior twins, parents, collectors or tree methods.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0. Only the locked dependency fetch needs network
access on a cold cache. The captured ELF is read as data throughout.

```sh
d=research/work-items/RE-009-abci-map-value-writers
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-009-node115-abci-rmp-l1map-staking-wide-row-serialize-fields/probe/Cargo.toml
python3 "$d/check.py"
python3 -m pytest -q tests/test_abci_map_value_writers_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) records build commands and controls. The checker rejects
an opcode mutation and catches changed call targets despite the relocation mask.
The test swaps each writer with every other layout, including all equal-length
pairs, and checks unique registry ownership. Use `--write` on check.py only to
regenerate the comparison files.

## Inferences and remaining gaps

The key/value types in Rust model widths. In particular a 24-byte key could be
another type with String's layout. The collector role follows from the iterator
paths and call ABI. Its exact implementation, wire encoding, error behavior and
nested calls remain open. All five probe collector sizes differ from native
(`collector_size` versus `layout.size`). The matches do not establish a linked
image, complete caller inventory or authenticated snapshot replay. Next trace
the 16-byte supply pair's two serializers in 0x52ece40 before attempting its
1,321-byte body.

## Registry reconciliation

These are independent cross-checks only. The first four extents are already
registered by [high-state-maps](../RE-009-node115-abci-high-state-maps/README.md)
and the fifth by node115-dcopy-4daa150. No additional map windows are claimed.
The first key is exactly 16 bytes at 0x454320 (mov edx,0x10 at 0x5af010f),
so the bytes passed to write_str end at token_to_genesis. The column probes
and unwind comparisons above also cover reserve_accumulators.
