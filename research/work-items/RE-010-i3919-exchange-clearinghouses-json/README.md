# RE-010 #3919 · JSON vector path from Locus to Clearinghouse

Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Exchange dependency closure. Static ELF virtual addresses, exclusive ends.
Base 441d5568df. verify.py uses the counter packet's compare.py. No gate change.

## Evidence

The JSON Locus readers reach these paths from map and sequence input.
[verify.py](verify.py) checks direct calls on complete FDE instruction
boundaries, including the wrapper and the vector's element call.

| Locus | Sites | deserialize_seq | VecVisitor | Element |
|---|---|---|---|---|
| 0x1f7e100 | 0x1f7eef8, 0x1f7f349 | 0x1e37e00 | 0x267d5e0 | 0x1f5e410 |
| 0x4112920 | 0x41136f5, 0x4113b56 | 0x3fcf3f0 | 0x38b1700 | 0x407a530 |

The two visitors pass a 13-byte name and 19 fields at +0xa5 and +0xaa
before the element call at +0xc1. Both names at 0x5f6dc5 and 0x7d2512
read Clearinghouse. All 19 pointer/length pairs at 0x643b0a0 and
0x648bc10 agree with the Rust descriptor after resolving pointers.
In particular bridge2_withdraw_fee precedes daily_exchange_scaled_and_raw_vlms.
This order also agrees with the [field inventory](../RE-008-clearinghouse-fields-115/README.md).
Cleanup at +0x160 and +0x1df uses 0x230f810 and 0x3d93110 respectively.
Both growth calls use slot 0x64e6118 to 0x43bd1d0. The element stride
is 0x510 at 0x267d640 and 0x38b1760. Allocation follows the
[MessagePack visitors](../RE-001-node115-clearinghouse-visitors/README.md)
for the two risk visitors. The sequence entry and result cleanup
are allocated to the enclosing Locus path in exchange. All four are
dependency comparisons. The previously registered 0x1e37e00 and
0x1d9f330 receive no additional credit.

## Implementation and comparison

| Complete range | Role | Raw | Outside RELA | LSDA bytes |
|---|---|---:|---:|---:|
| 0x267d5e0..0x267d810 | serde visitor | 494/560 | 492/492 | 65 |
| 0x38b1700..0x38b1930 | serde visitor | 498/560 | 492/492 | 65 |
| 0x3f28f40..0x3f2903e | core Result drop | 224/254 | 222/222 | 33 |
| 0x3fcf3f0..0x3fcf6b7 | serde_json sequence | 604/711 | 603/603 | 65 |

[probe.patch](probe.patch) changes only the ClsItem projection in the
MIT [order harness](../RE-008-fam-a-order-decoders/state/), tree
d3057711004887a942fc14e797a7dcb95006a873. It uses the existing
oracle_hip3 model as a source for field types. Four collection fields
have opaque scalar stand-ins to retain the observed stride. This probe
is for vector code generation and cannot decode actual Clearinghouse
state. The original five-field stand-in gives a useful negative
[control](control.log). Both visitors differ only at +0xa6 (7 vs 13)
and +0xac (5 vs 19) outside relocation fields.

The two visitors share one unlinked STT_FUNC byte sequence.
[bodies.bin](bodies.bin) stores 1,525 unique bytes for 2,085 distinct
target bytes. Zero raw matches, four qualified, 1,820 raw bytes and
1,809/1,809 fixed. [census.json](census.json) preserves all 69
four-byte PC32, PLT32 and GOTPCREL fields with addend -4, destinations,
helper comparisons and unwind records. Omitting any single field fails
the comparison. The placed body rejects each single-byte bit flip and a
one-byte start displacement. Placements come from #115. A second build
must reproduce bodies, symbols, relocations, CIE, CFA and LSDA records.
The two builds run under distinct Cargo targets with a no-op linker.

## Reproduce

From the root on Linux x86-64 with rustc 1.95.0 (59807616e), Cargo
1.95.0, Python 3.12, Capstone 5.0.7, pyelftools 0.33, binutils 2.42
and patch. Cargo.lock SHA-256
`3042d4417635a234a2fbc0a730f554f283e9509b5bb149a7067e04c1d41dfe02`.
Use fresh prefixes. Builds use release ThinLTO, checked overflow, v0
names and two Cargo jobs. Neither probe nor target executes.

```sh
p=research/work-items/RE-010-i3919-exchange-clearinghouses-json
mkdir -p work/houses
bash "$p/build.sh" work/houses/base control
python3 -B "$p/control.py" work/houses/base >work/houses/negative
cmp "$p/control.log" work/houses/negative
bash "$p/build.sh" work/houses/a
bash "$p/build.sh" work/houses/b
python3 -B "$p/verify.py" work/houses/a work/houses/b >work/houses/result
cmp "$p/offline.log" work/houses/result
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
```

Initial capture adds `--write` to verify.py and `--register` to the
census command before `make catalogue`.

## Results and limitations

[offline.log](offline.log) gives helper counts. The projected element
readers span 15,154 and 14,949 bytes against 19,132 and 18,835. The
417-byte model drops differ from both the element and temporary drops.
peek_error is 207 vs 102 bytes. The deallocator, memcpy import, unwind
PLT, full panic paths and transitive code and data remain open. Next
compare 0x3d93110 to the [first row drop](../RE-010-i3919-exchange-house-drop/README.md).

## Registration

0x38b1700..0x38b1930 was registered on main first, by
[RE-001-clearinghouse-vec-38b1700](../RE-001-clearinghouse-vec-38b1700/README.md). That entry stands. The comparison above
remains here as a second result and is not registered, so this packet does not count it.

0x3fcf3f0..0x3fcf6b7 is registered on main by the second-band JSON packet (`node115-p16-json2-3fcf3f0`), and that entry
stands too. 0x3f28f40..0x3f2903e was registered on main first as `node115-json-newtype-3f28f40`. This packet counts one
window, 0x267d5e0, 560 bytes.
