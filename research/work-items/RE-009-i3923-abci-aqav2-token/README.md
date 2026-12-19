# RE-009 #3923 ABCI checkpoint token record

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Original probe at 8c5059c459, rechecked at 3cacac2966. Static ELF virtual addresses throughout.
Do the four 20-byte fields share one wire representation?

## Evidence

The direct checkpoint path is 0x422ed40 (call 0x422ee82) to
0x3c13960 (0x3c13f61) to 0x3d35d60 (0x3d35e76) to 0x415fbd0
(0x415ff52) to **[0x3c466b0, 0x3c46965)**. The checker decodes the
enclosing .text FDEs, verifies these edges and compares the whole last
FDE with the Rust object symbol. At 0x3c466cf serializer byte +11
selects a map or array of eight via 0x3d4f6d0 and 0x3d50270.
Named keys use 0x41c6110. The string pool at 0x7b9b61 reads
`testrsteaerciewotsh`. The first error stops subsequent writes.
The success discriminator is 0x8000000000000004.

| Field | Record offset | Value path |
| --- | ---: | --- |
| tes | 72 | 0x3c4676c via 0x64e4d08, then write_str |
| trs | 92 | 0x3c467d1 via the same GOT slot, then write_str |
| tea | 112 | 0x3c4681b calls 0x3d40000 |
| erc | 132 | 0x3c4685c calls 0x3d40000 |
| ie | 152 | 0x3c468a2 calls boolean writer 0x4199640 |
| wo | 0 | 0x3c468ba calls 0x3d35250 |
| ts | 64 | 0x3c468df passes key 0x7b9b71 and a word to 0x3d35040 |
| h | 32 | 0x3c468f7 calls 0x3d30c60 |

The RELATIVE addend of the GOT slot is 0x2eabb50, matching
impl-serde to_hex_raw. Both calls pass 20 input bytes, a 42-byte
buffer and a zero trim flag. In contrast, 0x3d40000 tests serializer
byte +10, writes 20 binary bytes via 0x4199e30 in the compact case
and formats prefixed hex for the human-readable case. The two
[map fields](../RE-009-i3923-abci-aqav2-map-fields/) contain their own
key references. Aqav2TokenInfo and the Date/Wei interpretation follow
the [reader hypothesis](../RE-001-node115-fam-a-type-drop-glue/harness/l/src/spot_evm.rs).
Their domain names and the nested history layout remain inferences.

## Reproduce

Use Python 3.12 with pyelftools 0.33 and Capstone 5.0.7 on Linux x86-64,
rustc 1.95.0 (59807616e). From repository root with fresh directories:

```sh
p=research/work-items/RE-009-i3923-abci-aqav2-token
python3 -B "$p/rebuild.py" work/token-b --fetch
python3 -B "$p/rebuild.py" work/token-b
python3 -B "$p/rebuild.py" work/token-c
python3 -B "$p/verify_token.py" work/token-b work/token-c >work/token.log
cmp "$p/offline.log" work/token.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The optional fetch populates the Cargo cache. Builds use the MIT
quote-token serializer probe plus [token.rs](token.rs), the vendored
impl-serde 0.4.0 and locked const-hex 1.14.0, serde 1.0.228,
rmp 0.8.14 and rmp-serde 1.3.0. Release ThinLTO, 16 CGUs, overflow
checks, opt-level 3, four jobs, -Csave-temps. No executables run.
Initial capture adds --save to verify_token.py. On the base register
with `bash "$p/register.sh"` and `make catalogue`.

## Comparison and limits

[bodies.bin](bodies.bin) is unlinked compiler output. [census.json](census.json)
holds the native bytes, actual relocation fields, helper comparisons,
two source controls and unwind bytes. Both builds agree, 616/693 raw
and 601/601 outside six PC32, fifteen PLT32 and two GOTPCREL fields
(four bytes each, addend -4). All 23 destinations checked. The 24-byte
CIE matches raw and the 68-byte FDE matches after placing its CIE
distance and initial PC. No LSDA or vtable reference in the record.
0x2928d10 and 0x5a2b210 pass the fixed-byte census but differ in
destinations. Neither receives credit.

The same-length key change tes to set survives code comparison but
fails literal equality. Replacing trs with Fixed yields 646 bytes.
The checker rejects 601 fixed-bit changes, 23 changed destinations and
both one-byte extent changes. See [offline.log](offline.log).

All nine distinct value, length and string helpers match outside
their own relocation fields. The initial build emitted a 791-byte
Fixed helper with a tail jump. An additional variable-length binary
writer alone gave 796 bytes with the same tail jump. Retaining a
function pointer to Fixed::serialize in that second generic writer
keeps the ordinary calling convention in the named serializer instance.
Blob is a compiler probe only. Dropping its root reproduces the 791-byte
negative control without changing the 693-byte caller.

The resulting 795-byte object at the tea and erc call edge is identical
to the independently compiled [EVM fixed writer](../RE-011-evm-fixed-rmp-3d40650/)
for 0x3d40000. The verifier checks 771/771 fixed bytes, all six
destinations, the lowercase digits in the object and target, and placed
CIE/FDE. Its nested binary function still calls write_bin out of line
(62 bytes against 332 at 0x4199e30). No helper credit. Resolving this
inlining difference, deeper helper placement, full inbound ownership
and whole-component identity remain open. No gate change.
