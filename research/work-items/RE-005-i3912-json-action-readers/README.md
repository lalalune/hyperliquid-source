# RE-005 #3912 · Two JSON Action readers

Action-wire, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 9a7dff5d02. These were two remaining misses in
RE-010-alt-action-deserializers. Can both dispatchers be reproduced
while retaining the difference between their error cleanup paths?

## Observed extents and inbound E8 references

| FDE | .text interval, end excluded | Caller start and call opcodes | Raw | Outside relocation fields |
|---|---|---|---:|---:|
| 0x11880a8 | 0x2bd34f0..0x2bd6066 | 0x1d77ef0 at 0x1d77f3e, 0x1f5ab90 at 0x1f5affa and 0x1f5b628 | 9857/11126 | 9846/9846 |
| 0x11efddc | 0x36bf4f0..0x36c2030 | 0x3fd7b40 at 0x3fd7faa and 0x3fd85e2 | 9918/11072 | 9808/9808 |

Each reference is checked against the enclosing extent and rel32
destination. See RE-005-i3912-action-wire-ownership-delayed-envelope
for the action key at the first 0x1f5ab90 call site. No callers are
registered by this packet. Neither compiled body matches raw. A separate comparison covers the upper
reader’s call to a specialized Serde visitor, detailed below.

## Compilation hypothesis and negative control

The StrRead path in an independently built Rust harness reproduces both
FDEs. build.sh retains the from_str entry point in the harness. In its
temporary copy it selects the repository's serde_json 1.0.152 and maps its
source prefix to the observed diagnostic path. The 1.0.154 trial also
matched the upper text but its read.rs location was 597:9. Both targets
use 570:9, plus de.rs 1434:17 and 1445:17 twice each. All ten Location
structures and paths are checked. This does not uniquely identify a release.

The two modes borrow the drop users from RE-008-alt-state-type-decoders.
Implementing the generic trait on Action places the users in the same
codegen unit as its decoder. Implementing it on the JSON reader gave a
10953-byte upper candidate with an out-of-line serde_json::Error drop.
The upper mode also uses the two outlined enum readers from
RE-005-i3912-action-decode-outlined. The lower mode retains the derived
readers and takes the address of drop_in_place for std::io::Error
inside one of the generic methods. This is a means to reproduce codegen.
It does not establish the original source organization.

In the lower control, both methods instead use the error drop directly.
This produces 11122 bytes. At both cleanup sites it loads the word at
r12+8 into rdi. The upper dispatcher does that at call operands +434 and
+1063 (decimal), calling 0x36db3e0. The lower target copies r12 to rdi
and adds eight before each call, two extra bytes per site. Its operands
at +436 and +1067 call 0x2c96c90. Both helpers (206 and 209 bytes)
match outside four GOT references to 0x64df4a0 and one PLT reference
to 0x63f0a50. The former is inferred to be _rjem_sdallocx. The latter
resolves through 0x64ee178 to _Unwind_Resume. The control body, its
hash and both instruction sequences are retained in comparison.json.

## Relocations, unwind and remaining gaps

Only four-byte PC32, PLT32 and GOTPCREL fields are excluded from the
text comparison, 320 in the lower body and 316 in the upper. All addends
are -4 except the second table reference in each function, +128. A
single 125-entry section holds two relative tables. The second starts
132 bytes after the first. The checker verifies that the overlapping
view has the same entries adjusted for the base, then checks all 33
and 92 destinations inside each body. Table addresses are 0x609a2c and
0x609ab0 below and 0x79a7fc and 0x79a880 above. All literal bytes and
string lists agree. CIE and CFI agree under the repository comparator,
as do both 88-byte LSDA records. The Expected vtables at 0x642af38 and
0x6472b48 have null drop, size 32 and alignment 8. Their respective
formatters at 0x21d5f00 and 0x3b5f020 match all 24 bytes each.

The two direct PLT calls per body resolve to _Unwind_Resume. Of the other
109 direct calls per body, 77 lower and 71 upper have same-build helpers
matching outside their own relocation fields with no failing available
data checks. 31 lower and 37 upper differ in length. The lower visit_map at
0x1fb1200 has nine fixed differences. The upper
0x3a8cb60 has one. Counts are per call site. The 19 GOT calls per
reader include eight memcpy, three deallocations, six panic calls and
two serde_json methods. invalid_type at 0x5c54bd0 matches outside its
relocations. StrRead::parse_str at 0x5c56b60 measures 619 bytes against
1484 compiled. The GOT slots and local targets are checked. Names of
local functions are inferred. Transitive helper bindings, exact link
placement and runtime behavior remain open. No duplicate table, twin or caller
receives additional coverage. No gate change.

## TaggedContentVisitor::visit_map

The upper Action reader calls 0x3952980 from 0x36bf786 (operand +663).
FDE 0x122a7e0 covers 0x3952980..0x3952ecf. The initial object showed
nine fixed differences, all between offsets 609 and 622. A direct
RawVec::grow_one call occupied five bytes. The target uses a six-byte
indirect call followed by a shifted jump and different alignment NOP.
Adding one out-of-line push of a pair of Serde Content values to the
temporary library makes rustc share the grow_one specialization across
crates. The driver and its Action decoder are unchanged. No field is
masked to compensate for call width.

The new object has 1239/1359 raw-equal bytes and 1219/1219 equal
outside 35 four-byte relocations (20 PLT32, nine GOTPCREL and six
PC32). CFI and the 136-byte LSDA agree. The two diagnostics, two
read.rs locations and two Display formatter pointers agree with
the object references. The call through 0x64e13b8 points to 0x16a06c0.
The growth helper is still 38 bytes against 100. Of 30 outgoing code
references excluding _Unwind_Resume, 21 reach matching fixed text,
seven have size gaps including four peek_error sites, and two
_rjem_sdallocx sites lack compiled bodies. These counts include the
formatter pointers. Their own relocations are not closed. The visitor
is a vendored-crates instance reached directly from the matched
first-party reader. No credit for the lower visitor or further helpers.

The root registry already covers 0x3952980 under foundation as
node115-i3929-hse2-3952980. This build independently reproduces its
object SHA-256 5f987219fe459ad10bee37af94160c30390614526db3894f6799e630431bff8a.
Record 435 in RE-002-node115-harness-rematch-01/census.json reports two
read.rs 597:9 discrepancies. Our caller-linked build also reproduces
the target locations at 570:9. The original registry and earlier negative
results are preserved. Only the two Action readers receive new coverage.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, Rust and Cargo 1.95.0.
From repository root use new work paths. The build uses the existing
harness with locked offline dependencies, ThinLTO, opt-level 3, overflow
checks, 16 codegen units and saved ELF objects. No executable is run.
The first object replay accepts --write to regenerate the records.
The offline replay rejects short extents, changed fixed instructions,
swapped table entries and case changes to the type literal.

```sh
p=research/work-items/RE-005-i3912-json-action-readers
for x in d e; do
    bash "$p/build.sh" work/jfull24$x
    python3 -B "$p/check.py" --build work/jfull24$x
done
python3 -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Registration uses python3 -B "$p/check.py" --register and make catalogue.
