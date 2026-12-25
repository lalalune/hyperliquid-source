# RE-005 #3912 · Order.t from Serde buffering to Trigger writers

Component `action-wire`, Linux x86-64 node #115, ELF virtual addresses.
`artifacts/node/115/hl-node` has SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The source baseline is `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
This bounded non-UI change reconstructs the serialization of the `t` field
through two buffered writers, MessagePack, and compact and pretty JSON.
It makes no change to any completion gate.

## Results

Two separate offline builds gave identical captures of 38 whole compiler
functions, 19,904 bytes including controls. [comparison.json](comparison.json)
contains each original ELF relocation, source offset and digest, raw difference
offsets, comparison, referents, unwind evidence, and call sites.
[bodies.bin](bodies.bin) contains only the unlinked ET_REL bytes. The seven
candidate comparisons use all 136 original four-byte fields. The two replacement
rows overlap prior copy records and should never be counted twice.

| #115 range, end exclusive | Attribution | Raw equal | Equal outside fields | Fields | LSDA bytes |
|---|---|---:|---:|---:|---:|
| `0x25120e0..0x251238e` | Serde buffered field | 614/686 | 610/610 | 19 | 52 |
| `0x25125d0..0x2512887` | Serde buffered field | 623/695 | 619/619 | 19 | 52 |
| `0x25b9e40..0x25ba425` | serde_core map entry | 1368/1509 | 1357/1357 | 38 | 0 |
| `0x2762a10..0x2762b7a` | Trigger, compact JSON | 306/362 | 306/306 | 14 | 20 |
| `0x27634a0..0x2763753` | Trigger, pretty JSON | 583/691 | 583/583 | 27 | 40 |
| `0x2762e40..0x27631b9` | Trigger, owned MessagePack, replaces xcopy | 825/889 | 825/825 | 16 | 20 |
| `0x2940140..0x294019c` | rmp-serde field, replaces dcopy | 80/92 | 80/80 | 3 | 0 |
| Total | 3 first-party, 4 vendored-crates | 4399/4924 | 4380/4380 | 136 | 184 |

The isolated `byte_progress.load_coverage` check in [offline.log](offline.log)
reports 1,942 first-party bytes and 2,982 vendored bytes. The five starts
outside the two replacements account for 3,943 bytes. This is a local proposal
check. The earlier `0x25db0d0` and sibling `0x2763760` serve as context only.

## What the target shows

`Order` at `0x2893090` loads `"t"` from `0x5fe98e` into RSI, sets EDX to 1,
and calls `0x25120e0` at `0x28932b9`. The caller at `0x28926d0` passes the
same key and length in RDX and ECX, uses RDI for the result, and calls
`0x25125d0` at `0x2892998`. The compiler emits these as
`serde::private::ser::content::SerializeStruct<E>::serialize_field`.
The smaller result is consistent with `serde_json::Error`. Success returns
zero. The larger one matches `rmp_serde::encode::Error`. It copies 24 error
bytes or writes `0x8000000000000004` for success.

Both test input byte +9 against 2. The limit path loads the index from byte
zero. Five ELF `R_X86_64_RELATIVE` pointers at `0x6433d50` and five lengths
at `0x5f2648` pair the names Alo, Ioc, Gtc, FrontendMarket, LiquidationMarket
with 3, 3, 3, 14, 17. A `Tif` unit variant (tag `0x12`) becomes the `tif`
entry in the `limit` struct variant (tag `0x1b`, index 0).
The trigger path calls `0x2762b80` or `0x27631c0`. Tag `0x1c` takes the
error branch. Otherwise 64 bytes of child Content go into a box for
`trigger` (tag `0x14`, index 1). Both paths append an 80-byte key/value
pair, growing the vector through slot `0x64e5f98` on a full allocation.
These enum and ABI names are inferences from compiler matches. No Rust
layout guarantee is assumed outside the measured builds.

The borrowed MessagePack chain runs `0x2893510 → 0x2940140 → 0x25db0d0`.
The middle function's three relocation fields are at +20, +36, and +61.
The first names `t` at `0x5fe98e`. When output byte +11 requests names,
`0x25e8750` writes this one-byte key. A failed write propagates the error.
Success and the unnamed path tail-jump at `0x294017c` to `OrderTypeWire`.
The prior `node115-dcopy-2940140` explicitly left the concrete type unknown
and reported two differing referents. The new parent and child prove this
specialization in the actual Order chain. The limit path calls `0x2278880`
and `0x25da920`. The trigger path calls `0x227bbb0` then `0x2763760`.
The owned path enters `0x2762e40` from `0x25daec7` inside `0x25dad80` and
uses output +27 to choose a map or array of three.

The two flag offsets are significant. At `0x2763774` input +8 enters EBP.
`0x2763806` ORs BPL with `0xc2` for the MessagePack boolean. The byte at
+9 enters R15D at `0x276377b`, spills to `[rsp+15]` and returns at
`0x2763839`. The test at `0x276389b` selects `tp` at `0x5ed239` for zero,
`sl` at `0x5ed23b` otherwise. This corrects the reversed offset description
in the earlier `RE-005-i3912-trigger-writers` narrative for this layout.
The owned writer loads +8 and +9 at `0x2762e54` and `0x2762e5b` and passes
the second byte to the independently matched `Tpsl` body at `0x2402020`.

Compact JSON enters `0x25b9e40` by a jump at `0x293aeb4`. Its limit switch
has five relative offsets at `0x5ef5e0`. The trigger branch at `0x25ba0a7`
calls `0x2762a10`. That writer emits `isMarket`, `triggerPx`, `tpsl` using
`0x259ef80`, `0x25a4a60`, `0x25947d0` in order. The last specialization
tail-jumps to `0x2401f40`. Pretty JSON takes a distinct route through
`0x293ad64 → 0x2598f40` and `0x2599105 → 0x27634a0`. The pretty writer
calls `0x25a2440` and `0x25a0750`, then `0x26077c0` for the key and
`0x2402170` for the payload. It updates the formatter nesting depth and
uses the line-break and closing-brace strings at `0x5f7355` and `0x5f60c9`.
The pretty parent `0x2598f40` remains an incoming edge only.

## Implementation and controls

[order.rs](order.rs) and [json.rs](json.rs) use the MIT implementation in
`src/node115-alt-trading-action-serialize/src/types.rs`. The extra tagged
enum and Display caller request specific generic instantiations. Their names
do not suggest new protocol variants. [build.sh](build.sh) uses the
repository's locked `RE-010-i3912-action-serializers-rmp0814` harness for
dependencies. It stages rmp-serde 1.3.0 in a disposable directory, exposes
`FallibleWriter`, and keeps the two variant serializers out of line. JSON
uses the unmodified library. The owned probe reuses the MIT
`RE-005-i3912-trigger-writers/trigger.rs`. ThinLTO uses 13 codegen units
for the new sources and eight for that probe with overflow checks enabled.

The ordinary `is_named` guard matches the 92-byte field writer. Expressing
the same valid Rust bool as `u8::from(flag) == 1` matches the borrowed
644-byte Trigger. Each profile misses two fixed bytes on the other function,
+14/+15 or +282/+283. Forcing `Tif` inline changes the table-register
choices at +136/+140 and +142/+146. All four failed functions are retained.
These are separate compiler comparisons. No single build reproduced both
branch spellings. The other 27 positive support comparisons carry no new
coverage claim.

[replay.py](replay.py) checks whole functions against unique `.text` FDEs.
It compares range, augmentation and CFI instructions apart from trailing
DW_CFA_nop alignment. For exception tables it follows the compiler FDE's
PC32 relocation and compares the complete section. FDE pointer addresses
depend on layout. Code masks come only from PC32, PLT32 and GOTPCREL
records with addend -4 and zero compiler fields. Every proposed call,
literal, switch, panic Location, dynamic slot and unwind target is checked
separately. For Locations the path suffix and line/column are compared.
The comparison also checks the JSON escape and hex tables.

A diagnostic pass disables code reads in all seven intervals while predicting
the operands. It uses disjoint compiled callers, matching helper bodies,
existing `RE-010-alt-action-serializers` JSON witnesses, ELF data and known
child bases. Duplicate helper choices use nearest complete matches. All 136
predicted displacements agree. This uses target layout information and earns
no linked-byte credit. Only original rustc object bytes are proposed. All
4,924 one-byte bit flips, 136 shifted destinations and 14 changed extents are
rejected. The controls run with Python optimization enabled too.

The quantity call reaches `0x41c57f0`. The local decimal helper has 562 or
565 bytes against 915 in the target. The local RMP string writers have
1,270 and 532 bytes against 1,184 and 650. The verifier checks independent
archived evidence from `RE-004-node115-wire-qty-decimal-string` and
`RE-002-node115-rmp-encode-link` for context. The local profile does not
reproduce these helpers. The model covers nonnegative prices through
`i64::MAX` with eight implied decimal places. Its guard for larger unsigned
inputs is a model boundary. Validated field behavior does not establish an
error policy for arbitrary invalid values, allocator equivalence, or a full
node link.

## Rebuild after the serializer input changed

The original [offline log](offline.log) covers the first compiler capture.
A subsequent change to `src/node115-alt-trading-action-serialize/src/types.rs`
invalidated its input hash. Two independent builds at `5e7e83a69420`
reproduced all 38 compiler sections, including the four negative controls,
and the same 19,904-byte archive. The [integration log](integration.log)
records both source digests and every changed CIE back-reference in the
object FDEs. The only record changes were those 16 offsets. CFI programs,
LSDAs, relocations, source bodies and all four negative results agree.
The refreshed comparison retains the new unmodified object FDEs.
The optional proposals can read the two earlier copies either in the
original shards or in the replacement records' `prior_candidate` history.

## Reproduce

Use the repository root on Linux x86-64. The exact versions and build logs
are in [offline.log](offline.log). Rebuilding uses Rust and Cargo 1.95.0,
Python 3.12.3 and pyelftools 0.32. Replay of the archived ET_REL captures
uses the Python standard library and repository tools.

```sh
p=research/work-items/RE-005-i3912-order-type-trigger
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -O "$p/replay.py"
python3 -B -O -m unittest -v tests/test_action_wire_order_type_trigger_115.py
bash "$p/build.sh" work/order-type-a
bash "$p/build.sh" work/order-type-b
python3 -B "$p/replay.py" --builds work/order-type-a work/order-type-b
bash "$p/check.sh" work/order-type-a
objdump -d -Mintel --start-address=0x25120e0 --stop-address=0x251238e artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2763760 --stop-address=0x27639e4 artifacts/node/115/hl-node
```

Recording used `--builds work/a work/b --record`. The optional
`--candidate` and `--helper-candidate` outputs use prior copy records
from the integration checkout, supplied through `--previous` and
`--helper-prior`. They preserve those originals in `prior_candidate`.
They never update the registry. [check.sh](check.sh) runs only local
synthetic Rust tests from [cases.rs](cases.rs) against five Tif variants,
all four market/side combinations, five quantity boundaries, field offsets
and error sizes. The captured node is read statically. The visor is unused.
The next question is whether the 1,244-byte pretty JSON parent can be
reproduced with its specialized out-of-line Tif ABI.
