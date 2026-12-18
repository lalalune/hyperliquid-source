# RE-001 #3929 · MessagePack data fields of four success replies

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tree 99ca2fd252. Static only. Four unattributed FDEs in the s3 ledger.
Allocation action-dispatch, dependency vendored-crates (rmp-serde).
No gate change.

## Evidence

ELF virtual addresses with exclusive ends. Each site in the 15-arm writer
0x4d8ead0..0x4d8fcc8 writes the indicated tag, then passes r14 as the
serializer and r15 as the payload. See census.json for the call blocks,
target bytes, differences, symbol bindings, CIE and CFA. The earlier
RE-001-i3925-vaults-owner-ledger/enum_arms.py traces this enum from the
status and response envelope in 0x5922bd0. The success enum identification
and allocation follow that evidence.

| Tag | Call | Field FDE | Payload | Raw | Stable |
| --- | --- | --- | --- | --- | --- |
| setGlobal | 0x4d8ee9d | 0x4e0e2d0..0x4e0e38e | string sequence | 178/190 | 174/174 |
| liquidation | 0x4d8f0c8 | 0x4e0eeb0..0x4e0ef6e | unsigned sequence | 178/190 | 174/174 |
| createVault | 0x4d8effe | 0x4e0f970..0x4e0fa72 | address | 245/258 | 242/242 |
| createSubAccount | 0x4d8f186 | 0x4e0fa80..0x4e0fb82 | address | 245/258 | 242/242 |

The last tag comes from 0x450960. The first three are inline stores.
All four writers test the byte at +0x1b. Named mode appends 0xa4 and
the literal data. Zero spare capacity before the marker and at most
three bytes remaining after it take distinct reserve paths to 0x5963a10.
Array mode skips the key. The sequence writers tail-transfer on both
paths. The first targets 0x527ab30, with 24-byte steps at 0x527ac1a and
four calls to write_str at 0x57cf5d0. The second targets 0x52abd30,
with eight-byte steps at 0x52abe2e and four calls to write_uint at
0x57cfd20. The other two pass capacity 42, length 20 and zero trim
to GOT 0x64e4d08 (RELATIVE to 0x2eabb50), then call 0x57cf5d0.

## Inference and comparison

The probe exposes rmp-serde 1.3.0 SerializeStruct::serialize_field via
a by-value Compound wrapper with a constant key. The Vec<String>,
Vec<u64> and address types are layout and serialization hypotheses.
The compiler boundary is inferred. An initial borrowed Compound probe
produced 185 and 255 bytes, with extra buffer reloads. The selected
probe reuses the MIT address wrapper and build settings of
RE-001-node115-outcome-sub-deployer-rmp. Two clean builds give the same
three object functions (two unique byte strings) for four target FDEs.
The vector bodies coincide before relocation. Their different symbols
and element calls distinguish them. The address pair shares one source
offset and all four destinations.

Four relocation-qualified, zero raw-equal, zero unmatched among the four.
846/896 raw, 832/832 stable. Only 14 PLT32 and two GOTPCREL four-byte
object fields with addend -4 are masked. Each stable byte flip fails.
A low-bit flip per field survives masking and fails the destination check.
A shortened frame fails the unwind check. No LSDA or vtable call observed
in the four bodies. The 142-byte reserve and 398-byte hex helpers agree
outside their relocation fields. No helper credit. Source and target
lengths differ for the two collect_seq functions (720/728 and 777/767),
write_str (498/650) and write_uint (926/901). Transitive relocations,
helper identity, original types, compiler partition and parent identity
remain open. Next compare the delayed reply and its nested id field.

## Reproduce

From repository root on Linux x86-64 with Rust and Cargo 1.95.0,
Python 3.12.3 and Capstone 5.0.7. The probe uses the checked-in lock
and vendored paths plus cached impl-serde 0.4.0. ThinLTO, 16 codegen
units, opt-level 3, checked overflow, saved objects. No executable run.

```sh
p=research/work-items/RE-001-node115-success-data-fields
python3 -B "$p/census.py" work/success-fields-clean --build
python3 -B "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Initial generation adds --write to the census and --register to the
registration step before make catalogue. The object reader and FDE
parser come from RE-002-node115-json-l1map-pair-seq and tools.
