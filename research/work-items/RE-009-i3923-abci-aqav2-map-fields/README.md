# RE-009 #3923 · ABCI checkpoint map fields wo and h

Target Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout a435003e38. Static only. All addresses are ELF VAs.
Which map iterator layouts account for the two fields following ie?

## Evidence

The checker follows direct calls from the ABCI state writer to the
serializer for the record with keys tes, trs, tea, erc, ie, wo, ts, h.

| FDE start | Call site | Destination |
|---|---|---|
| 0x422ed40 | 0x422ee82 | 0x3c13960 |
| 0x3c13960 | 0x3c13f61 | 0x3d35d60 |
| 0x3d35d60 | 0x3d35e76 | 0x415fbd0 |
| 0x415fbd0 | 0x415ff52 | 0x3c466b0 |
| 0x3c466b0 | 0x3c468ba | 0x3d35250 |
| 0x3c466b0 | 0x3c468f7 | 0x3d30c60 |

The first map uses the record base in r14. The second receives base
+32. The field helpers test serializer +11 before writing their keys.
Both handle the high-bit niche in the first word, distinguish an empty
tree root and construct the two iterator slices for wrapped deque
storage. Each hands nine words to its sequence serializer.

| Field | Complete .text FDE | Key | Row bytes | Sequence |
|---|---|---|---|---|
| wo | [0x3d35250,0x3d35368) | 0x7b9b6f | 16 | 0x416c190 |
| h | [0x3d30c60,0x3d30d81) | 0x7b9b73 | 40 | 0x418c390 |

The wo arm multiplies indices by 16 using shifts. The h arm uses
indices times five with scale eight. The
[reader projection](../RE-001-node115-fam-a-type-drop-glue/harness/l/src/spot_evm.rs)
suggests Aqav2TokenInfo, Date, Wei and DayHistory. Those names and the
precise types are inferences. These two bodies establish row strides
and field dispatch independently of the record interpretation.

## Reproduce

Linux x86-64, Python 3.12, pyelftools 0.33, Capstone 5.0.7,
rustc 1.95.0 (59807616e). From repository root in fresh directories.
Only compile and compare. Neither captured nor linked programs run.

```sh
p=research/work-items/RE-009-i3923-abci-aqav2-map-fields
b=research/work-items/RE-009-node115-abci-rmp-l1map-quote-token-status-serialize-field/probe
cargo +1.95.0 fetch --locked --manifest-path "$b/Cargo.toml"
python3 -B "$p/rebuild.py" work/aqav2-a
python3 -B "$p/rebuild.py" work/aqav2-b
python3 -B "$p/verify_maps.py" work/aqav2-a work/aqav2-b >work/aqav2.log
cmp "$p/offline.log" work/aqav2.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[rebuild.py](rebuild.py) extends the MIT quote-token probe, replacing
both final map fields in separate builds with wo or h. A NonZeroI32
date projection pairs with u64 or DayHistory { u64, f64, u64, bool }.
Existing locked rmp-serde 1.3.0, rmp 0.8.14, 16 codegen units,
ThinLTO, release opt-level 3, overflow checks, four jobs and
-Csave-temps. First capture used --save on verify_maps.py.
On the base apply `bash "$p/register.sh"` then `make catalogue`.

## Comparison and limits

Two builds agree. wo matches 270/280 bytes raw and 268/268 outside
relocations. h matches 279/289 and 277/277. In each STT_FUNC the
only masks are a PC32 literal and PLT32 calls to write_str and
collect_seq, each four bytes with addend −4. The 24-byte CIE matches
raw and the 60-byte FDE after placing the CIE distance and PC. No LSDA.
[census.json](census.json) stores target bytes, controls, hashes,
caller path and helper comparisons. [bodies.bin](bodies.bin) holds
unplaced compiler bytes in ascending VA order. See [offline.log](offline.log).

Changing wo to ow or h to x preserves the code but fails literal
comparison. A u32 amount gives a 277-byte writer. The verifier checks
545 single-bit fixed-byte mutations, six operand changes and four
extent changes. It records all same-size fixed-byte hits and requires
the common caller to select just the two registered here. The four
twins outside this pair get no credit.

The 1270-byte string writer matches outside relocations. The wo
sequence gives 1753 versus 1131 bytes and h gives 1360 versus 1451.
Both native sequences already have [dependency evidence](../RE-002-i3929-l1map-rmp-sequences/).
No sequence or other helper credit. Complete element encoding, full
placement, container behavior and the identity gate remain open.
