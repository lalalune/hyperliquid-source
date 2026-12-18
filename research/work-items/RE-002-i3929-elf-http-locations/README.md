# RE-002 #3929 · HTTP and Rust library panic Locations in RELRO

RR04 ELF integration, Linux AMD64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 9910e556eb. Foundation allocation. Static only, no gate change.
Can compiler objects explain the unpaired Location records and identify
the client allocation referenced by the map.rs panic path?

## Data comparison

Start with [the data partition](../RE-002-node115-data-objects/objects.tsv.xz).
Select every 24-byte panic location with zero compared bytes in that
snapshot and a path in the six HTTP build dependencies below or the
rustc 59807616 library tree. The denominator is specific to that snapshot.
Other evidence can overlap it. Addresses are ELF virtual addresses.

| Path group | Complete caller | Object only | Open | Total |
| --- | ---: | ---: | ---: | ---: |
| bytes | 21 | 86 | 0 | 107 |
| h2 | 53 | 315 | 0 | 368 |
| http-0.2.12 | 0 | 103 | 0 | 103 |
| hyper | 0 | 122 | 0 | 122 |
| tokio | 8 | 213 | 0 | 221 |
| z_forks/hyper-fork | 215 | 404 | 32 | 651 |
| alloc | 9 | 239 | 0 | 248 |
| core | 6 | 155 | 0 | 161 |
| std | 4 | 141 | 0 | 145 |

Of 2,126 target addresses, 2,094 reproduce all 24 stored bytes and the
full path referenced by the sole eight-byte RELATIVE slot. That is
50,256 file bytes, including 16,752 zero slot bytes and 33,504 other
bytes. There are 904 matching distinct path/length/line/column tuples
out of 918. The linker addends are observed. The object supplies an
R_X86_64_64 reference to independently compiled path bytes. The checker
validates these bytes at the observed address and uses byte_progress
compare_data against the actual dynamic entries in each extent.
Controls reject a flipped line bit, a shifted path, a shifted addend,
an omitted relocation and truncation. No linked-address prediction or
registration of data windows. The data partition itself stays unchanged.

For each target, scan .text for signed PC-relative displacements, then
require a RIP-relative LEA decoded from an FDE start. Every selected
record has a witness. This covers that form of reference only. A caller
match requires a whole compiled symbol of identical extent, equality
outside its four-byte PC32, PLT32 and GOTPCREL fields and a PC32
relocation at every selected LEA displacement in that FDE for the group.
Each must refer to the matching record in that same build. External
data symbols resolve by unique object name within the ThinLTO link.
For example, the references to 0x645e188 from 0x14f5600, 0x14f5d90
and 0x14f65d0 lead to section 189 of Hyper codegen unit 11. In the
HTTP group, including these external edges raises the count from 120
to 151 callers and from 238 to 297 Locations. The library group adds
16 callers for 19 Locations. The two caller lists share 0x171f2a0
and 0x2e7c100. Across the lists, four unwind comparisons differ by
padding, the rest agree. Other relocations may still name different
helpers. The [read packet](../RE-002-i3929-elf-http-read/) selects
the parser symbol by the poll_read_from_io edge.

Object-only matches have weaker evidence. One compiler record can
explain several target copies without identifying the target
monomorphization. For example, 0x641c910 needs h2 hpack/table.rs
226:43 from the unoptimized object. The optimized probe lacked that
record. The library probe adds VecDeque equality, array and OnceLock
clone, integer exponentiation and BufRead::split to reach the final
twelve library records. The probe types exercise library code and
do not establish the original application types.

The 32 misses occupy 768 bytes. All are fork paths. Ten have a
same-column and same-path candidate in a matching caller that disagrees
on the line. At 0x15ce880, +343 and +368 select service/oneshot.rs
lines 60 and 67 through 0x6400e78 and 0x6400e60. The build gives 62
and 69. At 0x2e7d610 +901 it gives 280 versus 287. Keep these failures.
A next test is whether another published Hyper revision explains the
offsets across the files without changing the recovered config layout.

[http.log](http.log) and [library.log](library.log) use F for the FDE
start, exclusive end, unwind record and data VA @ instruction VA +
decimal displacement field offset in the function. C gives the matching
object, section, code hash, symbol, frame comparison and mask offsets.
X shows cross-object references. T gives tuple ID, path, raw record,
line and column. S is a representative source object, code section,
offset, defining object (dash for local), data section, path addend
and symbol. D gives target VA, path VA, tuple and verdict. H records
the negative line controls with target and source lines in that order.

## Arc allocation in the connector

[arc.log](arc.log) and [records.json](records.json) cover the one new
rust-alloc dependency window [0x15c2b10,0x15c2cfd). The full compiled
Arc::clone_from_ref_in body matches only this FDE. Of 493 bytes,
461 agree raw and all 461 outside eight compiler fields agree.
CFA, CIE, LSDA, personality and type comparisons agree. The allocation
size is 160 bytes and the first two words are initialized to one.
The +454 field references 0x63fd998. Codegen unit 13 imports the
Location from unit 9, whose 90-byte path resolves to alloc btree/map.rs
306:46 at 0x4449e9. The unwrap helper is reached via GOT 0x64df830.

Two direct calls at 0x158d161 and 0x15ae71a pass RBX+16, save the new
pointer and decrement the old reference count. The +215 clone_subtree
at 0x153ea90 and +475 UniqueArcUninit cleanup at 0x15b9680 match
the compiled helpers outside fields with equal unwind comparisons.
The cleanup symbol names hyper::client::connect::http::Config. Together
these support an Arc copy of the connector configuration including
the BTreeMap. The callers' full code, GOT helper semantics, resume
binding and deeper call trees remain outside this claim. No other
function gets credit here.

## Reproduce

Linux x86-64, Python 3.12.3, NumPy 2.3.5, Capstone 5.0.7, rustc/Cargo
1.95.0 and GNU ar. The two locked harnesses are the read packet's
patched Hyper client and the [server harness](../RE-002-i3929-h2-tracing-log-census/harness/),
lock SHA-256 `0ecb88bf5af23ace1f1f621b542d7afecbf35e23b7509f10325d5d5cf51e8928`
for the latter. Both use ThinLTO release with overflow checks.
[build.sh](build.sh) adds unoptimized objects for generic and otherwise
eliminated paths. [library.sh](library.sh) reads the installed rustc
archives and builds the library probe at opt-level 0 and 3. Dependencies
must be cached. No node, client, server or probe execution. From repo root
two fresh builds gave identical reports.

~~~sh
set -eu
p=research/work-items/RE-002-i3929-elf-http-locations
for d in i25C i25D; do
  bash "$p/build.sh" "$d"
  bash "$p/library.sh" "work/$d"
  for group in http library; do
    python3 -B "$p/compare.py" "work/$d" "$group" >"work/$d.$group.log"
    cmp "$p/$group.log" "work/$d.$group.log"
  done
  python3 -B "$p/arc.py" --check "work/$d" >"work/$d.arc"
  cmp "$p/arc.log" "work/$d.arc"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
python3 -B -m pytest -q tests/test_node115_data_objects.py tests/test_rr04_data_and_executable_integration_115.py
make verify catalogue-check
~~~

The arc.py --record and --register modes generate the compiled body,
evidence and upsert_windows entry in dep-rust-alloc-02.
