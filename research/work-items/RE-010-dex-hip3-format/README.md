# RE-010 #3920 · Which writer grows on the Hip3 byte error?

Component dex-registry. Static Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base c9fedb45ea. All addresses are ELF virtual addresses, ends
exclusive. No new registration, ownership transfer or gate request.

## Observation

The [joint Rust build](../RE-010-dex-hip3-joint/) reaches the same
writer through the template, unsigned decimal and Expected callbacks.
The displacement at 0x4e17580+91 selects 0x549df20. Its +105 calls
0x4892290, whose +31 uses GOT 0x64df6e8 for 0x141e3a0. This is the
even argument pointer case. The aligned stack array starts at rsp+24.

The outer format at 0x44f07a contains two short literals of length 14
and 11 with a default argument marker 0xc0 after each. At 0x141e46b
the accumulated literal length doubles to 50. The nonempty leading
literal excludes the small leading-placeholder case. The function
requests that many bytes through 0x64df480 and passes the resulting
String and 0x63f3d50 to 0x1680500 through 0x64df6f0. The String table
has size 24, alignment 8, drop 0x141c960 and methods 0x141e8f0,
0x141e7e0 and 0x141ed80 at +24, +32 and +40. The separate error Debug
table 0x63f3ca0 has size 0, alignment 1 and method 0x141e7c0.

At 0x1680534 the writer loads +24 and saves it at rbp-88. Both literal
calls at 0x1680575 and 0x16805c4 use this slot. Only the short form is
needed here. The argument call at 0x1680666 uses the callback at +8 of
a 16-byte entry. The default marker selects flags 0x60000020 with zero
width. The two arguments take these routes.

1. The first uses 0x64dfed0 for 0x5c4f380. Entry 1 of the 18-way table
   0x945134 selects 0x5c4f537. The nested format at 0x44c06b has literal
   lengths 9 and 1. The unsigned callback through 0x64e0a98 reaches
   0x1689420. The linked usize and u64 names share one 266-byte body.
   The decimal pair table is at 0x46ea12. At 0x1689516 the positive
   argument and zero prefix length feed 0x167e9d0 via 0x64dfa00.
   With no sign or alternate form, 0x1686260 skips both prefix writes.
   At 0x167ea6a the formatter loads +24 and tail jumps at 0x167ea86.
2. The second uses 0x57a6f70, which selects +24 of 0x64a8db8.
   The method at 0x5616770 takes +24 of the writer table and forwards
   17 bytes at 0x7d06df, `struct Hip3Schema`.

## Inference on successful allocation and ordinary returns

Each row follows the short literal lengths and decimal digit count.
The final 17-byte write is the first to exceed available capacity.

| Byte | Length before final write | Spare | Final length | Requested new capacity |
|---|---:|---:|---:|---:|
| 0–9 | 36 | 14 | 53 | 100 |
| 10–99 | 37 | 13 | 54 | 100 |
| 100–255 | 38 | 12 | 55 | 100 |

The unsigned comparison at 0x141e90b branches on strictly greater
at 0x141e90e. The call at 0x141e943 reaches 0x141c980, which checks
addition carry and takes the maximum of 8, twice the old capacity and
the required size. At 0x141c9bd it calls 0x141e0e0. Nonzero old
capacity selects realloc via 0x64df588. The 100 is the request size.
Actual allocator rounding and success are unknown.

The [first-field](../RE-010-dex-hip3-first/) visitors 0x1865570 and
0x48398b0 stop at Hip3Limits on nonempty copied bytes. Their two
different Expected methods both pass 17 bytes from 0x7d06ce. Their
error constructors call the same format helper. The verifier checks
both routes against those target bodies separately. The length
calculation applies to each, without assuming that these visitors
can reach the boxed schema or that they appear in this joint build.

## Implementation and comparison

[verify.py](verify.py) rebuilds the joint probe including its four-unit
negative, requires its complete prior report, then walks from the
error and Unexpected references in the five-unit image. LLD map
placements distinguish the selected definitions. [records.json](records.json)
retains full FDEs, body hashes, raw differences, instruction samples,
data, CFI and the format_inner LSDA. Edges give decimal field offset,
ELF relocation type, node destination, symbol offset, role and GOT
pointee where applicable. The only text masks are four-byte PC32,
PLT32 or GOTPCREL object fields with addend -4. Symbol disambiguators
are removed for reporting after comparison. Both switch tables are
reconstructed from object PC32 addends in each image. Tables of
pointers require absolute object relocations and RELATIVE addends.

| Set | FDEs | Raw equal | Equal outside RELA | Fields |
|---|---:|---:|---:|---:|
| Prior joint link | 14 | 5,644/5,951 | 5,627/5,627 | 81 |
| Formatter extension | 18 | 5,129/5,397 | 5,109/5,109 | 72 |
| Distinct total | 32 | 10,773/11,348 | 10,736/10,736 | 153 |

Of the extension, two functions match raw and sixteen qualify only
with relocations. These shared helpers include functions previously
compared separately by the first-field and [cap](../RE-010-dex-cap-tree/)
packets. The increment establishes their actual placement in this
link. No additional component byte credit is taken.

[offline.log](offline.log) records both sets. Each entry mutation and
single mask omission fails. Flipping a linked field changes its decoded
address while passing the mask. Redirecting the error call to the
allocation slot fails destination equality. Swapping write_str and
write_char RELATIVE addends or redirecting the Debug method leaves
table bytes unchanged and fails symbol placement. The length check is
static arithmetic over the observed literals for all 256 values.
It does not run the node, the probe or the allocator.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33, Capstone 5.0.7 and rustc 1.95.0 (59807616e, LLVM 22.1.2, bundled
LLD), use two fresh directories.

~~~sh
p=research/work-items/RE-010-dex-hip3-format
(cd "$p" && sha256sum -c MANIFEST.sha256)
for n in a b; do
    python3 -B "$p/verify.py" "work/format-$n" --build >"work/format-$n.log"
    cmp "$p/offline.log" "work/format-$n.log"
done
~~~

Omit --build for existing dependency directories. Use --write to
regenerate the report. The [boxed harness](../RE-010-dex-hip3-boxed/)
uses batch 10 locked offline dependencies, five jobs and a temporary
serde_core result branch. The joint driver uses ThinLTO import limit
70, checked overflow, opt-level 3, v0 symbols and saved objects. The
earlier probe's type assumptions and allocator-api2 stand-in carry over.

## Limits

The shared formatter bodies and edges leave the allocator, panic and
unwind implementations, imports, other Unexpected arms' callees and
global layout open. The two parent MessagePack readers and the JSON
reader remain unmatched. Next isolate the duplicated cold error blocks
in 0x1e14ba0 and check their incoming edges before changing the probe.
