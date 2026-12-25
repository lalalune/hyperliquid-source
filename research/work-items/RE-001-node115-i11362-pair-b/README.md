# RE-001 / #11362 · Who owns the two uses of VoteEthDepositAction?

**Recommend action-wire for 13 existing #115 windows (22,074 bytes).**
The same type is both a direct wire Action and a field of a different Action.
[decisions.tsv](decisions.tsv) separates the eight bridge visitors (1,407 bytes)
from the five foundation decoders tagged vendored-crates (20,667 bytes).
This packet changes no registry entries, comparison totals or gates.

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Verified source and registry base `83bb201e3d9b90e3a98fbcd76d7cc39c9759cc40`
on local paired main `b3bf5274e4bec670e6f22d8c41234b90500762dc` plus one commit.
The shared checkout advanced from `f4e5fbc811a78e03a8e687943a2c8276e93a1d5f`
during research. The replay on the verified base reproduced the stored
records and decisions byte for byte. Scope is this work item only.
Offline static analysis, no captured execution.

## Evidence

The [owner packet](../RE-001-node115-function-owners/README.md) lists
`VoteEthDepositAction` as `payload-part`. Its `type_table.py` stops the entire
caller frontier at the first named type. The five named wrapper decoders
therefore hide the paths through 13 unnamed dispatchers in the nearest-type
column. The direct-caller column retains both. Earlier #3912
[serializer evidence](../RE-005-i3912-tagged-arm-bridge-deposit/README.md)
already distinguishes the two writes. Here the original reader arms, field
visitors and relocated visitor objects resolve the disputed type and bodies.

All addresses are ELF VAs with exclusive ends. [records.log](records.log)
retains FDE prefixes and body hashes, switch and arm bytes, signed table
entries, string slices, RELA records, call edges and full visitor bytes.
The verifier uses the digest-specific section offsets. Subtract 0x1000 for
.text and 0x2000 for .data.rel.ro. Other cited sections use VA as file offset.
The .eh_frame_hdr search locates the FDE. Its CIE encoding, PC and range,
complete linear decode and registry body hashes are checked separately.

* At 0x2bd6140 the switch at 0x2bd623b uses signed i32 offsets relative to
  0x609c20. Slot 45 lands at 0x2bd7a0c and passes `VoteEthDepositAction` (20)
  and `[user, usd, ethId]` (3) at 0x643ffd8 to 0x2011090 via 0x2bd7a2d.
  Slot 83 lands at 0x2bd62ba and passes `L1ValidatorVoteBridgeDepositAction`
  (34) and `[action]` (1) to 0x2023b70 via 0x2bd62db. This second decoder
  itself calls 0x2011090 at 0x2023e78 and 0x2024099.
* On the fall-through past the compare with 6, the two arms set eax to
  0xb3 and 0xd9 respectively and join the store at 0x2bd8373. All 13
  dispatchers have the same two slot, argument and tag relationships.
  Independently the MessagePack writer 0x36b1600 subtracts 0x86 for these
  tags. Its table at 0x799f5c selects 45 and 83. With `Action` and `type`
  it supplies wire strings `VoteEthDepositAction` and
  `l1ValidatorVoteBridgeDeposit` to 0x46cc8b0 and 0x421cde0 respectively.

| Direct decoder | Wrapper decoder | Field table | visit_bytes | Expected vtable | expecting |
|---|---|---|---|---|---|
| 0x2011090 | 0x2023b70 | 0x643ffd8 | 0x288a660 | 0x6427a08 | 0x292dd50 |
| 0x20baff0 | 0x208e6d0 | 0x643ffd8 | 0x288a550 | 0x6427a08 | 0x292dd50 |
| 0x39efd10 | 0x39b4100 | 0x6492b38 | 0x46954e0 | 0x6470538 | 0x4692c80 |
| 0x3a85fe0 | 0x3a93c80 | 0x6492b38 | 0x46953d0 | 0x6470538 | 0x4692c80 |
| 0x572ce20 | 0x5719290 | 0x64b6060 | 0x58d9a00 | 0x64ac550 | 0x5942670 |

Each direct decoder references `struct VoteEthDepositAction with 3 elements`
and the arm's field table, calls its byte visitor twice and loads a vtable
with header (0, 0, 1). Its +24 R_X86_64_RELATIVE addend points to a 25-byte
visitor formatting `struct VoteEthDepositAction` at 0x7da50d. Each byte
visitor uses that decoder's table, compares the three keys bytewise and
returns field indexes 0, 1, 2 in the high byte of its success words.
The whole .text E8/E9 scan into these 13 starts reconciles 33/33 hits with
decoded calls, comprising 13 direct, 10 nested and 10 field calls.

## Inference and implementation

Apply the owner packet's direct payload rule even with the second nested use.
The visitor bindings support the same allocation as the prior field visitor
moves. Under its derived-code rule the five decoders contain the type's own
visitor logic. Recommend reviewing their dependency tags with that allocation
and replaying affected comparisons before any move. No change is proposed for
the wrappers, generic helpers, bridge processing or surrounding dispatchers.
The Rust source path remains unknown. No new Rust build, normalization,
behavior test or whole-ELF comparison was attempted.

## Reproduce

From the repository root at the base plus this packet, Linux x86-64, Python
3.14.10, Capstone 5.0.7, one process. [validation.log](validation.log) records
the offline replay and input hashes. Registry shards are read one at a time.

```sh
set -e
P=research/work-items/RE-001-node115-i11362-pair-b
W=work/i11362-pair-b
mkdir -p "$W"
sha256sum artifacts/node/115/hl-node
python3 -B "$P/verify.py" > "$W/verify.log"
cmp "$P/records.log" "$W/verify.log"
sed -n 's/^owner\t//p' "$W/verify.log" > "$W/decisions.tsv"
cmp "$P/decisions.tsv" "$W/decisions.tsv"
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

34/34 focused FDEs decoded, 33/33 existing start-matched windows checked.
0x4e11020 has no registry entry at its start on this base. All 26 reader
arms and both writer arms passed. Controls reject a one-byte target shift,
the swapped slot, the wrong type literal, a different visitor relocation and
a field-key bit flip. These are local checks on extracted data. Indirect
callers, other tags, complete helper and relocation closure and six other
payload-part types remain open. No full-scope gate requested.
Next trace the input holder and output of 0x4e11020 to establish that
dispatcher's own specialization.
