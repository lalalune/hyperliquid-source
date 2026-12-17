# RE-010 · #3912 · Action error reply converters

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Checked at `68481418fab4b1f4dda0713da9175f55cdf350cf` plus this packet.
The [earlier comparison](../RE-015-node115-action-error-describe/README.md)
left two converters uncredited because their formatting vtables differed.
Does every slot lead to an equivalent Rust method, including the second
writer reached through `write_fmt`?

## Observations

All addresses are ELF virtual addresses. The three 586-byte FDEs each
load one String vtable at +88 and +203. The Debug vtable for
`core::fmt::Error` appears at +412 and +451. Its sole method references
the five bytes `Error`. The location in each panic arm resolves to
the same rustc 1.95.0 alloc/src/string.rs line 2916 column 14.

| Converter | String | Debug | write_fmt | Nested String | Reserve | Grow |
| --- | --- | --- | --- | --- | --- | --- |
| 0x25f77a0 | 0x6433078 | 0x6433540 | 0x2dd34d0 | 0x64512e0 | 0x231e050 | 0x231dc90 |
| 0x46de430 | 0x6493700 | 0x6493748 | 0x44dcd70 | 0x648c4f0 | 0x43bd910 | 0x43bd550 |
| 0x4e4c690 | 0x649daa0 | 0x649db78 | 0x4f2cdb0 | 0x649f870 | 0x5963a10 | 0x5963650 |

In each row the second String vtable points back to the same
`write_fmt` method. The other three entries are separate copies of
drop, `write_str` and `write_char`. The linked Rust build uses one
table recursively. [check.py](check.py) compares both sets of node
methods with the linked Rust bodies and checks the shared allocator,
memcpy import, format writer and reserve destinations. The two
allocation helpers per row are independently linked Rust windows from
RE-002. The checker compares their full 142 and 233 bytes again and
follows the reserve call at field +96 and the four growth calls.

The two new converter windows are 0x46de430..0x46de67a and
0x4e4c690..0x4e4c8da. The first converter remains the control.
The three jump tables agree on all 418 offsets. All three masked arms
call the [public-code lookup](../RE-010-i3912-action-public-codes/README.md)
and reference the same 27-byte formatting template. The lookup's full
1,672-byte table agrees with the rebuilt match arms. The exception
tables agree on all 44 bytes including seven call-site ranges.

## Evidence

Change types: non-ui

Test results: [Offline checks](validation.txt) and
[regression tests](../../../tests/test_action_wire_reply_converters_115.py).
For each converter and each link the checker rejects a changed initial
opcode and shifted bindings in ten comparisons with 36 fields in total.
The tests also redirect nine method slots, change a final jump-table
entry in each copy and change a landing pad in each exception table.
Only the independently authored Rust harness is compiled. Neither
the harness nor the captured executable runs.

Proof of change: [First build](rust.json), [second build](second.json),
[linked Rust bytes](rebuilt.hex) and [node comparisons](comparison.json).
The first build matches 490 bytes raw in each converter. The 24 remaining
fields occupy 96 bytes of PC32, PLT32 or GOTPCREL operands from
`.rela.text`. Rebinding the four-byte displacements to the checked
destinations recovers every byte. Both builds were checked separately.
The captured converter bodies differ between builds only at offsets 326
and 327 in the PC32 reference to the format string. Crate and anonymous
symbol hashes vary across source directories. Reproduction compares
symbol roles after removing these hashes, checks field offsets, widths
and kinds, and verifies the referenced data in each link.

The prior harness uses synthetic error codes. This build imports the
independent Rust code generator and retains the stand-in Display body.
Adding a separate u32 code collection keeps element size and alignment
as reserve arguments. The original single-layout experiment produced
97/259-byte string writers against 108/270 bytes in the node. The
new build reproduces both writers. Its own reserve and grow functions
remain shorter at 127 and 206 bytes. Both captures retain those
unequal bodies. No helper, allocator or data bytes receive new credit.
Original crate boundaries, why the configuration is forced, the
meaning of the flag and component-wide identity remain open.

Runtime logs: [validation.txt](validation.txt). The original lock requires
four unavailable local package versions. The separate [Cargo lock](rebuild.lock)
uses cached memchr 2.8.3, serde_json 1.0.154, strum 0.26.3 and
strum_macros 0.26.4, which also moves heck to 0.5.0. The harness and
configuration sources are copied to a fresh ignored directory before
changing the pins. The original manifests, evidence and lock stay intact.

## Reproduction

From the repository root with Cargo and rustc 1.95.0 on Linux x86-64,
Python 3.14, pyelftools 0.33 and Capstone 5.0.6, use two fresh paths
under work/. Omitting `--links` replays the committed captures.

```sh
set -eu
d=research/work-items/RE-010-i3912-action-reply-converters
run_check() { uv run --offline --with pyelftools==0.33 --with capstone==5.0.6 python -B "$@"; }
run_check "$d/build.py" work/reply-first
run_check "$d/build.py" work/reply-second
run_check "$d/check.py" --links work/reply-first/target/release/app work/reply-second/target/release/app
run_check "$d/check.py"
run_check tests/test_action_wire_reply_converters_115.py -v
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
