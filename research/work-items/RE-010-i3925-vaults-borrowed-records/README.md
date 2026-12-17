# RE-010 #3925 Borrowed Vault user states

Vaults. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 19662ac30a plus borrowed-parents. Static only. Can derived Rust
records with real rmp-serde reproduce all three Wave 1 user states
and predict the operands without reading them?

## Evidence

ELF VAs, .text FDE extents in bytes. Calls from the 1451/1451/1631-byte
collectors enter the borrowed path. Each object has a single masked
hit and is byte-identical to the prior unplaced candidate.

| Direct call | Start | Size | Raw before | Outside slots | Placed |
|---|---|---:|---:|---:|---:|
| 0x222a148 | 0x28baef0 | 643 | 551 | 551 | 643 |
| 0x4176768 | 0x44a7470 | 707 | 623 | 623 | 707 |
| 0x52a45d0 | 0x4d7f3b0 | 679 | 610 | 595 | 679 |

Read the first two length calls, repeated string writer and distinct
time callee from 0x2401610, 0x38dc2c0 and 0x4d6eb40 respectively.
The middle writer calls the 486-byte f64 serializer used with
err_duration. The others call 417-byte writers shared with 0x293d5d0
and 0x4e0dab0. The 316-byte tuple encoders at 0x2294e00, 0x41d27b0
and 0x5320570 call the same array writer, then unsigned and signed
writers at offsets 140 and 213. The JSON ownership writers at
0x28ba5b0, 0x44a6f30 and 0x4d7f170 supply f and b references.
The owned records at 0x28baab0, 0x44a7740 and 0x4d7f960 supply n, v,
l and where applicable Time. The o address follows from onvl or the
middle region's oownershipn prefix. These are layout inferences chosen
after inspection. No borrowed Vault parent operands enter this rule.
All predictions survive zeroing the 65 record operands at once.

## Comparison and reproduction

The independent Rust UserState contains Ownership, Net and two Time
values. The first variant keeps Time out of line. The second outlines
serialize_f64. The third allows both to inline. Exact type names and
meaning of the balances remain unknown. See records.json for bounds,
xrefs, object and target hashes, slots and controls. Apply S + A - P
with addend -4 to 20 PC32 literals and 45 PLT32 calls. After placement
2,029/2,029 bytes agree raw, zero masks. Each CIE matches. Each 68 or
76-byte FDE matches after rebasing its CIE distance and initial PC.
No LSDA. Reject all 1,769 low-bit flips outside slots, each +8 mask
shift, each +1 destination shift and all three one-byte truncations.
Keep prior candidates. No new intervals, helpers or twins credited.

On Linux x86-64 with Python 3.12.3, pyelftools 0.33, Capstone 5.0.7,
Rust 1.95.0 (59807616e, LLVM 22.1.2), follow the two locked offline
ThinLTO release builds each of bn and bni in ../RE-010-i3925-vaults-records/
and outline41/43 in ../RE-010-i3925-vaults-borrowed-f64/. From root run

```sh
d=research/work-items/RE-010-i3925-vaults-borrowed-records
python3 "$d/check_records.py" work/{bn1,bn2,outline41,outline43,bni1,bni2}/out > work/records.log
cmp "$d/offline.log" work/records.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Both builds must agree. Replay uses borrowed-parents/check.py including
its cross-checkout symbol and unplaced frame normalization. Use --write
for records/bytes and --register for the vaults shard then make catalogue.
No executable run. See offline.log for all 21 helper comparisons. Only
the two collect_str bodies match outside slots in this build. Next isolate
the 59 versus 486 byte floating-point path. Transitive calls, data,
vtables, global unwind and the full denominator remain open. No gate change.
