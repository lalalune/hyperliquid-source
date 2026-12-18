# RE-005 #3912 · VoteJail chrono and diagnostic bindings

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Does the reconstructed CSignerAction decoder agree with the parser,
format items and error paths reached by its timestamp visitor?
This is an identity check on existing windows. It assigns no new
bytes, changes no owners and leaves the acceptance gates open.

## Call path and observations

The [owned Content reader](../RE-005-i3912-vote-jail-time/README.md)
established the route from the enum reader at 0x569f170 through
0x59febd0 and the struct variant 0x5793fc0..0x5794da9 to the two-level
timestamp reader 0x5743a60..0x5743c12. It retained a 2,938 versus
2,888 byte mismatch in the parser. This experiment uses the same
Rust probe and the same serde map-end hint. Only the chrono build
varies. The three upstream checks from that packet run again and
are excluded from the totals below.

The visitor 0x579ddb0..0x579e236 calls 0x1620be0 at 0x579decf
and 0x579e0aa. Both paths address the range 0x6405668..0x6405818
and use the conversion slot 0x64e1260 pointing at 0x1627e60.
Those out-of-lane functions are checked only as dependencies of
the visitor. The two calls take the same 18 items identified in the
[checkpoint analysis](../RE-009-node115-json-time-format-items/README.md).
The verifier compares all 432 stored bytes and resolves all five
R_X86_64_64 fields against the relative relocations in the node.
The punctuation in order is dash, dash, uppercase T, colon, colon.
The chrono 0.4.38 serde-only build differs at the discriminants of
13 items. Enabling alloc enables the owned literal and space variants
in src/format/mod.rs and restores the discriminants as well as the
complete parser comparison. Enabling std too gives the same body bytes
for the entire measured set. The target feature combination remains
ambiguous. With one chrono codegen unit the format array still agrees
but the parser and conversion grow or shrink to 3,992 and 1,627 bytes.

At 0x579df39 the object's call references a section symbol. Resolving
the sole whole-section function of that cold section binds visit_byte_buf
to 0x579d220..0x579d2d1. The two timestamp paths and this error path
share 0x64ac2f0. Its method at +24 resolves to 0x57a6fa0 and the text
`a formatted date and time string` at 0x457c60. The field visitor table
0x64adc10 has identical stored bytes. Its method at +24 resolves to
0x5a2ee90 and `field identifier` at 0x454c20. A swapped method fails.
Five table addresses resolve to four distinct methods. In particular
0x64ac240 and 0x64b7cd8 both resolve to 0x5c4f180. The slice table
0x64b7db8 resolves to `signer` and `jail_until`. The diagnostic at
0x64afae8 names the two-element CSignerAction::VoteJail variant.

## Results and controls

[Raw output](offline.log) lists start VA, whole FDE byte length,
equal raw bytes, equal fixed bytes, object relocation field count
and SHA-256 of each compiled body. The 28 distinct destinations
total 12,337/13,515 raw and 12,135/12,135 outside 345 object fields.
The masks cover four-byte relocations only. For 0x5793fc0, 0x5743a60,
0x579ddb0 and 0x579d220 the verifier follows the actual PC32, PLT32
and GOTPCREL operands and compares data or the called bodies, with
external release and unwind references checked by role. It additionally
checks the two distinguishing method literals. CFI and raw LSDA match
on the timestamp visitor and cold arm. Every measured body rejects
both extent changes and a flipped first fixed byte. The repeated alloc
build and std build must reproduce the exact candidate body bytes.

The serde Location at 0x64b0240 agrees on private/de.rs line 1716,
column 31. The absolute path and its length differ. The checks stop
at the measured helpers. Their recursive relocations, runtime allocator,
personality, unwind internals, final placement and whole-node behavior
remain open.

## Replay

Run at the repository root with fresh directories, rustc 1.95.0,
Cargo 1.95.0, Python 3.12.3, pyelftools 0.33, Capstone 5 and GNU
binutils 2.42. Use the existing locked rmp 0.8.14 control for the
dependencies. The build uses rustc directly, ThinLTO, overflow checks,
opt-level 3, five probe units and 16 chrono units except for single.
Neither the probes nor the node run.

```sh
p=research/work-items/RE-005-i3912-vote-jail-chrono
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-005-i3912-liquidate-rmp/liquidate.py work/fresh28-control --build --control
for mode in alloc repeat minimal std single; do
    bash "$p/build.sh" work/fresh28-control "work/fort28-$mode" "${mode/repeat/alloc}"
done
python3 -B "$p/check.py" work/fort28-{alloc,repeat,minimal,std,single} >work/check28chrono.log
diff -u "$p/offline.log" work/check28chrono.log
objdump -d -Mintel --start-address=0x579ddb0 --stop-address=0x579e236 artifacts/node/115/hl-node
```
