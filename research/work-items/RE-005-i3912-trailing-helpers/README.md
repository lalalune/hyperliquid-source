# RE-005 #3912 · Pretty JSON helpers called by trailingStop

This packet follows the [writer at 0x46d4190](../RE-005-i3912-trailing-json/README.md)
on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The question is whether independently built Rust helpers can account for the
13 changed bytes in the 552-byte escaping routine and the six length differences
from that writer's build. The earlier probe and its original control remain intact.

## Result

The new builds agree on **3,700 of 3,700 fixed object bytes**. Of 4,048 total
bytes, 3,709 already agree in the unlinked objects and 3,721 in the two local
executables. The 87 ELF fields cover 348 bytes. Independent placement gives
4,048 equal bytes, including all fields. The comparison spans 12 complete .text
FDEs, 1,033 instructions and 130 internal branches. The first eleven callees
have 45 references from the parent writer. The extra function, `finish_grow`,
is called by the reserve path.

| #115 start | Role | Earlier length | Rebuilt and target length | Fixed bytes | ELF fields |
|---|---|---:|---:|---:|---:|
| 0x1680e60 | panic | 18 | 18 | 14 | 1 |
| 0x1681da0 | addition overflow | 25 | 25 | 17 | 2 |
| 0x1681e40 | subtraction overflow | 25 | 25 | 17 | 2 |
| 0x43bd550 | finish_grow | — | 233 | 217 | 4 |
| 0x43bd910 | do_reserve_and_handle | 127 | 142 | 130 | 3 |
| 0x4598b80 | serialize_newtype_variant | 936 | 977 | 909 | 17 |
| 0x46708b0 | format_escaped_str_contents | 552 | 552 | 512 | 10 |
| 0x46ef430 | itoa unsigned u32 write | 352 | 321 | 293 | 7 |
| 0x4713ba0 | serialize_key | 494 | 520 | 480 | 10 |
| 0x4719120 | SerializeStruct end | 323 | 330 | 306 | 6 |
| 0x471ba50 | tagged serialize_struct | 781 | 784 | 704 | 20 |
| 0x5c54800 | Error::syntax | 121 | 121 | 101 | 5 |

The escaping routine now agrees at offsets 31–39, 72, 74, 75 and 77. Its four
reserve calls, two memcpy calls, one escape-table slot and three hex-table
references resolve correctly. The two GOT slots point to all 256 escape entries
and the adjacent 16 lowercase hexadecimal digits. The digits helper uses the
200 ASCII bytes for 00 through 99. The tagged entry compares two overlapping
16-byte slices of `$serde_json::private::RawValue`.

## Source and profile limits

The 16-unit build uses the existing [alt action harness source](../RE-010-alt-action-serializers/harness/src/main.rs)
with the locked [RE-010 dependencies](../RE-010-i3912-action-serializers-rmp0814/harness/Cargo.toml).
It supplies eleven functions and all 32 local references between them. Rustc
emits eight same-size itoa specializations and eleven struct-end copies here.
[extract.py](extract.py) selects the lowest linked address of each matching
symbol family and records all eligible addresses. It checks that direct
intra-profile references reach the chosen function, including the reserve
and escape calls from the newtype variant.

That profile outlines serialize_entry and yields a 513-byte tagged entry.
[probe.rs](probe.rs) uses a one-field fixture, a pinned serializer boundary,
a displayed value and vector growth with one codegen unit to keep the full
784-byte tagged helper. Its eleven calls into the other selected helpers
match Rust symbols up to ThinLTO copy suffixes. The local key is 515 bytes
and its reserve is 127 bytes. One key call and five reserve calls therefore
address different local implementations. For #115 placement those six
destinations use the separately rebuilt 520- and 142-byte functions.
The evidence supports a disjoint reconstruction. A single Rust executable
with the parent writer and all twelve selected instances remains open.

Both profiles use unmodified Rust library sources. The fixture supplies
a compiler context only. The synthetic tests separately serialize the
six-field alt action with both variants, present and absent activation
prices, boundary u32 values, ASCII control bytes, quotes, backslashes,
Unicode, three indentation styles and seven starting capacities. All 2,268
full outputs per build match an independently formatted expectation.
No captured executable ran.

## Verification and boundaries

[witnesses.py](witnesses.py) removes all twelve frames and rejects overlapping
reads during prediction. The 35 disjoint references include the parent
writer's call at 0x46d44f0, the MessagePack sibling at 0x46d3da0 and the
pretty sibling at 0x46d3550. Two unique overflow strings in .rodata supply
the other two destinations. Six diagnostic records agree on file role,
line and column. Their complete path hashes and lengths are retained
separately because the build roots differ.

[compare.py](compare.py) resolves 19 PC32, 36 PLT32 and 32 GOTPCREL fields
using S + A − P. Every field is compiler-emitted, four bytes wide, initially
zero and has addend −4. No other byte is masked. It checks all 61 earlier
writer fields and links the 45 internal calls to the corresponding helpers.
The ELF GOT, PLT and relative relocations distinguish memcpy and
_Unwind_Resume from internal targets. The latter's PLT slot is checked by
symbol. The fixed bytes, local links, unmasked placements, frame data and
original negative results are in [comparison.json](comparison.json),
[object.bin](object.bin), [local.bin](local.bin) and [placed.bin](placed.bin).
Mutations cover every fixed byte and every displacement byte. Each shifted
destination and omitted field fails.

All twelve unwind programs agree. Eleven comparisons exclude the FDE's
CIE distance and initial PC. The syntax routine additionally decodes the
indirect personality reference and PC-relative LSDA pointer. Its entire
24-byte exception record through the next LSDA agrees, including three
call sites and both nonzero landing pads. The local personality symbol is
rust_eh_personality. Its target counterpart has the same 1,439-byte extent.
This supplies no body-equivalence claim for the personality routine.

No helper adds registry coverage. The variant and tagged objects have
the same bytes and relocation geometry as their two earlier unlinked
registrations. The remaining ten already have registrations. The candidate
command emits only the parent writer's unlinked object for review, keeps
its original mismatch and leaves an empty helper shard under `work/`.
Placement results are separate evidence. No gate changes. External allocator
bodies, raw-vector error handling, panic formatting, cleanup, ErrorImpl drop,
dynamic libraries, application-wide dispatch and whole-ELF identity remain open.

## Reproduce

From the repository root with Linux x86-64 Rust 1.95.0, the cached crates,
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.32, use fresh output directories.
The two driver builds share the locked offline Cargo dependency cache.
Rebuild comparison checks the object bytes, relocation geometry, role mapping
and all placed bytes across checkouts. Local addresses and Rust metadata
hashes may depend on checkout paths. Both rebuilds in one checkout must also
agree on the entire local link report. The independent Python tests use the
standard library and repository ELF readers. See [offline.log](offline.log).

```sh
p=research/work-items/RE-005-i3912-trailing-helpers
(cd "$p" && sha256sum -c MANIFEST.sha256)
export CARGO_TARGET_DIR="$PWD/work/trailing-a/deps"
bash "$p/build.sh" work/helpers-a
bash "$p/build.sh" work/helpers-b
python3 -B "$p/compare.py" --builds work/helpers-a work/helpers-b --candidates
python3 -B "$p/compare.py"
python3 -B tests/test_action_wire_trailing_helpers_115.py -v
python3 -B tests/test_action_wire_trailing_json_115.py -v
```
