# RE-010 #3920 · Can a copied-byte Hip3 visitor reach its boxed schema?

DEX registry, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 2a5184fc81. All addresses are ELF VAs, ends exclusive.
Static evidence only. No new byte-window registration or gate request.

## Evidence

The [seed comparison](../RE-010-dex-hip3-seed/) found 36 different
fixed bytes at 0x4e17580+0x90. The call is present at 0x483998e. It requires
a nonzero first result word, which the preceding callee explicitly
sets to zero on every normal return. The other visitor uses the same
test with the opposite branch direction. This excludes both boxed
schema edges from these particular copied-byte paths. It leaves the
seed byte mismatch intact.

| Parent call | Visitor FDE | Empty helper | First byte | Custom error | Success-only PC |
|---|---|---|---|---|---|
| 0x1c3272c | 0x1865570..0x1865e26 | 0x17fbb40 | 0x2bc2e40 | 0x18be120 | 0x1865637 |
| 0x4ae908c | 0x48398b0..0x483a14a | 0x47d2d20 | 0x549dea0 | 0x4892290 | 0x4839946 |

The 39 bytes before each parent call store the two slice pointers
at rsp+0x4b0 and +0x4b8 and zero the count at +0x4c0. The visitor
passes an empty iterator to the length-error path with length 0. The
data and Expected arguments are 0x641f2c0/0x641ce90 or
0x6499cc8/0x64978f8. The format at 0x44a7ff has 31 bytes.

For nonempty input each visitor advances the iterator before checking
count overflow. The overflow calls use 0x642e2b8 or 0x649cef8 and
slot 0x64df520. The parent starts with count zero, so overflow here is
a boundary control. Otherwise each increments the count, zero extends
one byte and requests the first field at 0x18655dd or 0x4839933.
Both 125-byte callees pass Unexpected tag 1 and the byte as a u64.
The two zero-sized Expected vtables at 0x644bef8 and 0x64a8938 select
0x2c7cff0 and 0x5616b10. Both methods pass the same 17 bytes at
0x7d06ce, `struct Hip3Limits`. The format at 0x44f07a has 30 bytes.

Both routes call the corresponding custom error constructor with
aligned format arguments. Its even-pointer branch calls through
0x64df6e8, copies three result words and stores tag 6. The first-byte
callees write zero at +109, after this call. Thus 0x18655ea falls
through and 0x4839940 jumps to 0x4839a32. Both copy the 32-byte
error to result+8 and set the result head to 0x8000000000000001.
Neither branch depends on trailing bytes. This conclusion assumes
valid disjoint buffers, the observed iterator layout, ordinary returns
and the x86-64 calling convention.

## Implementation and comparison

[verify.py](verify.py) rebuilds the MIT batch 10 Rust probes and checks
the entire [16-unit](../RE-010-dex-hip3-low/) and
[64-unit](../RE-010-dex-hip3-visitor/) comparison records, including
both caller edges. These visitor bodies still qualify. Their complete
12,322-byte parents still have 1,893 and 1,892 fixed differences.
The verifier follows the compiled symbols from the first two calls
in each visitor. [records.json](records.json) retains complete FDE
and STT_FUNC bounds, raw comparison metrics, object RELA fields,
unwind results, placements, switch entries and visited PCs.
[offline.log](offline.log) gives per-body counts and mutation results.

| Function group | Distinct FDEs | Raw | Outside fields |
|---|---:|---:|---:|
| Invalid length | 2 | 157/186 | 154/154 |
| Hip3Limits from u8 | 2 | 213/250 | 210/210 |
| Custom error | 2 | 276/308 | 276/276 |
| Expected display thunk | 2 | 32/32 | 32/32 |
| Hip3Limits Expected method | 2 | 42/50 | 42/42 |
| Unsigned integer display | 1 | 258/266 | 258/258 |
| Unexpected display | 1 | 603/705 | 593/593 |
| Other formatters and fmt::write | 6 | 1,110/1,166 | 1,102/1,102 |
| LookForDecimalPoint Write methods | 3 | 288/294 | 286/286 |
| Total | 21 | 2,979/3,257 | 2,953/2,953 |

Five raw matches and sixteen relocation-only matches. Only the 76
four-byte object fields are masked in these helper comparisons. Both
builds must reproduce the same source hashes for the eleven shared
functions. All 21 pass CIE, CFI and applicable LSDA comparisons.
Placements use observed bases. A changed entry byte, omission of any
one field and swapping the two Limits tables are negative controls.
The last change passes masking but selects a different method.
No extra bytes are credited for these comparisons.

The signed table at 0x945134 has 18 entries. The object PC32 addends
minus their table offsets reproduce every destination relative to
0x5c4f380. Index 1 selects 0x5c4f537. It passes the value at +8 with
the integer format at 0x44c06b to the write slot at 0x64df6f0.
The object usize and u64 display symbols alias one section. The
length slot 0x64df6c8 and unsigned slot 0x64e0a98 resolve to 0x1689420.
Its two fields select the 200-byte decimal pair table at 0x46ea12 and
pad_integral slot 0x64dfa00. All 28 Unexpected fields are
placed, including the boolean, character, signed integer, string Debug,
floating-point and fmt::write references. Their six distinct targets
are 0x16896b0, 0x168a370, 0x1689590, 0x5c4f100, 0x5c4f650 and
0x1680500. The float wrapper uses a 16-byte, eight-aligned
LookForDecimalPoint writer. Its table at 0x64c1f80 selects write_str
at 0x5c4f000, write_char at 0x5c4efe0 and write_fmt at 0x5c4f160.
The latter references the same table. These additional arms describe
the linked formatter. The visitor byte paths only select unsigned.
The external pad, pad_integral, f64 Display and str Debug slots are
resolved but their bodies are outside this comparison.

The repository's Python x86 interpreter reads ELF bytes without
executing captured code. Each visitor has 518 cases. All 256 first
bytes are checked with length one and count zero, then with six bytes
and count MAX-1. Four exhausted cases cover null and equal pointers
at counts zero and MAX. Two more cover nonempty count MAX. Check
the iterator, arguments, sentinel, tag, payload and output bounds.
The formatter hook supplies three distinct words. The panic hook
checks the Location and stops. Separate callback checks follow the
unsigned dispatch and decimal conversion for 0 through 255 to the
write and padding boundaries. No allocation or formatting runtime
is invoked. Ten mutations change the first result word, branch,
custom error tag on both routes or unsigned payload displacement.
The high visitor reaches the unmodelled seed under the first two
mutations. The low visitor instead tries to report a missing second
element with length 1.

## Reproduce

Run at repository root with Linux x86-64, Python 3, pyelftools 0.33
and the locked inputs of the two visitor packets. Rust 1.95.0,
offline locked release, five jobs, ThinLTO, checked overflow, saved
objects, v0 symbols, import limit 70 and the original serde_core and
hashbrown prefix remaps. The two existing drivers select the library
codegen units. Use fresh output directories for each pair.

~~~sh
p=research/work-items/RE-010-dex-hip3-first
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in a b; do
    python3 -B "$p/verify.py" "work/first-low-$i" "work/first-high-$i" --build >"work/first-$i.log"
    cmp "$p/offline.log" "work/first-$i.log"
done
~~~

Omit --build to replay existing outputs. Use --write to regenerate
the report. Both pairs agreed. Original package layout, allocator,
formatting internals, unwind runtime, deeper calls and whole-component
identity remain open. The original probes' allocator-api2 stand-in
and type inferences carry over. Next isolate parent block ordering
on the map and sequence inputs that can actually supply a record.
