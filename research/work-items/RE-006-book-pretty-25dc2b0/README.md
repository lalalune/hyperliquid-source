# RE-006 #3915 · Shared lower-address pretty JSON BookOrder

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs in hex. Source baseline 9c9b63f060. No gate change.

## Evidence

Do the two occupied Entry paths in [the earlier link](../RE-006-book-json-23f91c0/)
admit a common Rust payload writer? Both placed 887-byte callers, 2404b10
and 2405200, have an E8 at +172 targeting 25dc2b0. The complete .text FDE
is [25dc2b0,25dca09), 1,881 bytes. The two Rust STT_FUNC bodies both
match only that FDE outside their object relocations. Count one VA.
The zR CIE at ca6ed8 and 68-byte FDE at d2b778 compare including the
state transitions after placement. The CFI log shows both records with
zero padding change.

| Keys in order | Input offsets | Observed behavior |
|---|---|---|
| p n | +0/+8 and +10/+18 | Presence test then 64-bit values to 243c060 |
| i | +10c | Omit false |
| r O | +e0 +e8 | Omit zeros, 64-bit values to 2caca90 |
| P | +d8/+dc | Presence test then 32-bit value to 243bf10 |
| u | +f8 | 20 input bytes and a 42-byte buffer to 2630fd0 |
| t | +10d | Pass byte to 260cdc0 even for the null case |
| c | +20 | Test compound state, call 2599c00 on map branch |
| o | +f0 | Pass 64-bit value to 260d7e0 before end at 260dbc0 |

These names, market types and Rust abstractions are inferences. The
pretty-only method uses a nonzero field count of ten (the maximum).
The JSON object always has u, t, c and o on success. This probe does
not establish a field count for a length-prefixed format. It calls
the [Tif probe](../RE-006-book-fields-260cdc0/) by value. A preliminary
generic field implementation reached 1,881 bytes but disagreed at
32 non-relocation bytes in four instruction pairs. Reading optional
numbers after borrowing the output buffer and entering the value
serializer before selecting the user address recovered the load order.
An out-of-line decimal writer, fallible checked hex helper and separate
nested entry preserve the observed call and error boundaries. The
buffer-size error is a probe assumption unreachable for this 20-byte
input. No inference of original source spelling or compiler flags.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, GNU readelf 2.42. From repository root with
work/i151/paired absent, run the following. No target execution.

~~~sh
p=research/work-items/RE-006-book-pretty-25dc2b0
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh"
python3 -B "$p/compare.py" >work/i151/replay.log
cmp "$p/offline.log" work/i151/replay.log
python3 -B -m unittest tests.test_orderbook_serde_types_115
~~~

build.sh stages the MIT RE-002-node115-trading-state-encoders harness,
its locked itoa 1.0.11 and vendored serde_json 1.0.154 in ignored work/.
It changes only staged sources, including serde_json inlining, key/value
split, shared invalid-state path and the helpers in values.rs. See
build.log for the staged hashes and two offline builds in separate
target directories. The lock is unchanged. ThinLTO, overflow checks,
opt-level 3, 16 CGUs and a one-CGU probe with saved objects.
Use --write for the records and --register for the existing component
registrar, then make catalogue and make verify catalogue-check.

## Comparison and limits

Both builds give raw.bin with 1,686 equal bytes. All differences fall
in four-byte ELF RELA fields with addend -4. Place S-4-P for 13 PC32,
31 PLT32 and eight GOTPCREL fields. bodies.bin matches 1,881/1,881
without masks. records.json contains decimal offsets, both symbol maps,
helper comparisons, Location bytes and the original comparison.
offline.log includes the call and constant checks and rejection of
1,881 individual low-bit flips, two length changes, 52 destination
shifts and swaps of the numeric writers, p/n and t/o.

Target-assisted placement. Chose offsets, prior VAs and literal contexts
after inspecting #115. No displacement from the subject supplies a
link value. Of three 1,850-byte FDEs, only 2599c00 calls the key writer
and both 260c1a0 and 260cee0 at the selected sites. Use its edges and
25dd560 for shared destinations, the registered 32-bit decimal writer
for P and unique .rodata contexts for all keys. Verify memcpy GLOB_DAT,
three GOT RELATIVE targets and the two serde_json panic Locations.
The local path and invalid-state line differ. No data credit.

No local direct helper body qualifies at its assigned destination.
Independently replay previously compared bytes for nine of ten distinct
direct destinations. Seven are placed, two qualify outside relocations
(2630fd0 and 260d7e0). Those comparisons do not validate the local
substitutes or their transitive dependencies. The nested 2599c00 remains
unmatched at 2,076 versus 1,850 bytes. Next separate its relationship
and description field writers at +2a0 and +2c0. Runtime behavior, data,
vtables, ownership denominator and whole-ELF identity remain open.
