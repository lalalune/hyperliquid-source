# RE-009 #3923 ABCI JSON snapshot envelope and two Exchange layouts

Partial static evidence for Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `fe3cb2e3e6458ea72f1e93535bfaa52a2fd1c5cd`.
Question — what do the JSON alternatives to the two MessagePack writers
serialize, and does matching the envelope identify the Exchange layout?

## Evidence

All coordinates are original ELF VAs. Direct calls at parent+0x142 and
parent+0x1c8 choose the MessagePack and JSON serializers respectively.
The two JSON functions are one-field pretty object writers. The 8-byte key
is `exchange` at 0x458fc8. They open with 0x7b, call the shared key writer,
write 0x203a little endian, dereference the first word of the input for
a fallible nested writer, then emit newline, indentation and 0x7d on success.
The error return bypasses the closing bytes. Both FDEs are 613 bytes.

| Parent | MessagePack | JSON envelope | JSON child | First child field (locus) |
|---|---|---|---|---|
| 0x50deb30 | 0x5481900 | 0x5481690..0x54818f5 | 0x55fc350 | 0x55e98c0 |
| 0x50dd9d0 | 0x5480950 | 0x5482640..0x54828a5 | 0x55fcdf0 | 0x55e9430 |

The one different envelope destination is at operand +0xa7. The 2,719-byte
children each begin with keys locus, perp_dexs and spot_books. Their 106
external references differ only at +0xa4 (the locus serializer). **57**
memory displacements in the first JSON child exceed their counterparts
by exactly 0xb70. For example, perp_dexs is at +0x4630 versus +0x3ac0.
There are 13 more such displacements inside the two locus writers.
All 70 pairs recur among the 73 shifted MessagePack displacements.
The three remaining MessagePack pairs each read a second word at +8
from an address already represented in JSON. The higher offsets are
0x1c60, 0x1c70 and 0x4358. The locus field aux is a separate immediate
adjustment at +0x35d, adding 0x7c0 or 0xb9b. The two paths through
0x5672940 and 0x5670ba0 use the same three-byte key and the entry
writers 0x509aae0 and 0x5084ac0 both store the literal null at +0x51.
These observations do not imply the whole Exchange is uniformly shifted.
[census.json](census.json) retains each pair. These are layout observations.
No field displacements are masked in the Rust comparisons.

## Implementation and comparison

[json.rs](json.rs) uses the locked vendored serde 1.0.229 and serde_json
1.0.154 with raw_value and unbounded_depth from the foundation small-map
workspace. The dynamic string key, display and reserve roots retain shared
formatting and allocation helpers. The probe uses a boxed, fallible Serialize
implementation to exercise the call boundary. Neither Box ownership nor
the payload schema follows from the wrapper. The map inside Payload is a
test instantiation only. The helper expects a string key in a Vec to succeed.
The whole 520-byte key writer matches, including its unreachable arm.
An earlier Result-returning isolated key probe yielded 522 bytes and a
609-byte wrapper. An attempted build of the entire dependency harness failed
at link time. Only the two library packages are needed for this object build.

| Whole STT_FUNC vs indexed FDE | Raw equal positions | Equal outside relocations |
|---|---|---|
| snapshot vs 0x5481690 | 555/613 | 549/549 |
| same snapshot vs 0x5482640 | 555/613 | 549/549 |
| key vs 0x510d230 | 485/520 | 480/480 |
| aux vs 0x509aae0 | 175/196 | 172/172 |
| format_escaped_str_contents vs 0x50a3510 | 516/552 | 512/512 |

Two object builds, five relocation-qualified comparisons, zero raw-equal,
one unmatched. The same unit-value probe is three bytes longer than
0x5084ac0. At +0x58 the latter adds 4 directly to the vector length in
memory. The 196-byte candidate adds 4 in rsi and stores it. No alignment
or credit is applied to this negative control. No new credit for these envelopes. The abci-p02 shard now covers 0x5481690.
The second shares its source body with a different child, and the key, string and 196-byte entry helpers
already have registered windows. Each mask is a real four-byte object
PC32, PLT32 or GOTPCREL operand. The record retains raw mismatch offsets,
symbols and every native destination. The wrapper uses memcpy at GOT
0x64df508, five reserve calls to 0x5963a10 and panic locations in
serde_json/src/ser.rs at 664:42, 2022:9 and 2032:9. No vtable dispatch is
seen in the wrappers. All five 24-byte CIE comparisons match. The FDE ranges and CFI match
for the four 76-byte records and the 44-byte aux record.
Only bytes 4..12 (CIE pointer and initial PC) are excluded. LSDA is absent.
Full source path
equivalence, nested serializer bodies and link placement remain open.

## Reproduce

Run from the repository root on Linux x86-64 with rustc 1.95.0, Python 3.12,
Capstone 5.0.7 and pyelftools 0.33. [offline.log](offline.log) records
the exact offline compiler calls. No captured code executes.

```sh
d=research/work-items/RE-009-abci-json-exchange-wrappers
python3 "$d/check.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Use --write only to regenerate bodies.bin and census.json. A changed opcode
fails comparison, a changed masked operand fails destination readback and a
swap between the two real child addresses passes masking but fails the
parent pairing. Next trace the two full 2,719-byte children through their locus calls. No gate change.
