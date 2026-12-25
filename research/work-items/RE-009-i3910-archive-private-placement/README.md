# RE-009 #3910 · Placing the archive block writer

Storage, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses with exclusive ends. All target work
was static. Only independently compiled Rust fixtures ran.

Can a reconstruction using the RocksDB wrapper, the 992-byte owned row
and the table tracker reproduce all calls and exception records of
`0x5828a30..0x5828f7b` when its own bytes are withheld?

**All 1,355 text bytes and 201 bytes of exception records agree.**
The text is one complete compiler `STT_FUNC` and node FDE. Its 318
instructions include 29 calls. The 201 bytes include the shared CIE.
They add no code coverage. The existing window
`node115-storage-3910-dec24-5828a30` gains 94 raw equal bytes without
changing its extent. No milestone or whole-component gate changes.

| Comparison at fixed positions | Equal | Compared |
| --- | ---: | ---: |
| [Unlinked compiler body](unplaced.bin) | 1,261 | 1,355 |
| Outside 116 compiler relocation bytes | 1,239 | 1,239 |
| [Placed compiler body](placed.bin), no masks | 1,355 | 1,355 |
| Header entry, CIE, FDE and LSDA | 201 | 201 |

The unlinked SHA-256 is
`d4a13b317f86d44e5f540484576a5bc863dc258ffae32f009037473fb8bfa4b6`.
The placed and target SHA-256 is
`b5ee41d8976300df897f28131df763d6aaffb603083bfad18ae286efd870049d`.
[records.json](records.json) includes the compiler symbol, relocations,
frames, observed addresses, instructions at caller sites and all 94 differing
offsets. [disassembly.tsv](disassembly.tsv) gives both instruction streams.

## What changed the reconstruction

[archive.rs](archive.rs) and [table.rs](table.rs) adapt the MIT
[entry count](../RE-009-i3910-table-entry-count/) and
[sibling writes](../RE-009-i3910-storage-dec24-row-writes/) at bede88b5df.
The saturating count spelling follows the
[two-cmov study](../RE-006-i3915-twap-user-count/). Returning the two
serializer Results directly left the body 23 bytes short. The
[block write](../RE-009-i3910-storage-dec24-block-write/) merged in
5a8dd2bcae identified per-branch error propagation. Applying that change
to `try_encode` in this separate build reproduces the prior unlinked
body exactly. See also its
[unwind comparison](../RE-009-i3910-storage-dec24-block-write-unwind/).

`Ok(if named(kind) { to_vec_named(row)? } else { to_vec(row)? })` returns
early on each error. An outer fallback supplies the empty vector.
Compiling `--cfg ctl_result` passes both Results through unchanged. The
[control](result.json) has 1,332 bytes, 290 raw matches, 277 matches
outside fields and different range, CFA and LSDA. Other source forms
may be equivalent. This identifies one working specialization. A single
generic definition matching all three sibling bodies remains open.

The linked text still comes entirely from this Rust build. [build.sh](build.sh)
uses serde 1.0.230, rmp-serde 1.3.0, rmp 0.8.14, chrono 0.4.38,
tikv-jemallocator 0.6.0, the vendored rocksdb 0.21.0 wrapper and the
existing [bindings-only crate](../RE-009-node115-db-table-delete/rocks-sys/).
Additional Rust roots keep selected children out of line. The static archive
is inspected as an object container. It does not provide a working database.

## Disjoint placement

The witnesses were chosen after examining #115. This is a test of
reconstruction from disjoint observations, with a known target. The
[predictor](predict.py) receives a pool of complete FDE bodies excluding
every function that intersects the store. It uses the following evidence.

* The [archive forwarder](../RE-009-i3910-archive-forward/) calls the
  entry at `0x5b579af` and supplies the panic-in-cleanup slot at
  `0x5b579f0`. Its UTC and unwind calls agree with the two row writers.
* The disjoint writers `0x57c49f0` and `0x57c5120` independently agree
  on 11 roles. These are the monotonic clock, batch creation, allocation,
  allocation failure, free, UTC, IO error release, put, batch destruction,
  database write and unwind resume. Each pair must agree on both call kind
  and destination. The exact 22 witness sites are recorded under
  `prediction.roles`.
* Four out-of-line children each have one hit among disjoint FDEs of
  the specified size. The table gives the required direct-call counts.
  The scan then supplies the row key builder at `0x51eb25f` and agrees
  on the clock twice.

| Role | Bytes | Candidates | Discriminating direct edges | Selected entry |
| --- | ---: | ---: | --- | --- |
| Tracker | 1,625 | 11 | 0x57c4620 × 1 | 0x51eb190 |
| Writer | 477 | 96 | 0x4e507b0 and 0x50e4c70 once each | 0x4e3a980 |
| Serializer | 533 | 42 | 0x57cf860 × 5 and 0x5af7a60 × 1 | 0x5af60d0 |
| Row release | 620 | 36 | 0x57db6f0 × 2, 0x5b4df60 × 1 and 0x5254400 × 1 | 0x57e3180 |

[compare.py](compare.py) takes the 17 distinct assignments and applies
only the object's 11 PLT32 and 18 GOTPCREL fields. Each must be the
zero four-byte displacement of its call, with addend −4. The stored
signed value is `S + A − P`, where `S` is the predicted function or
slot address. The table of known destinations is checked after placement.
The dynamic RELATIVE addends, direct FDEs and the `_Unwind_Resume` PLT
import are checked separately. The binder does not copy displacements from
the subject or derive them from the previously published candidate.

The preceding database write `0x58287c0` supplies the shared CIE,
the end of its FDE and its exception table. The next FDE begins
immediately after that record. The next exception table starts at the
four-byte alignment of its predecessor's end. The following surviving
records at `0x137f360` and `0x3d13f4` bound the missing pair. A unique
personality slot at `0x64efa28` and sorted header index 110798 complete
the placement. The object supplies the CFA program and the 12-site LSDA.

| Reconstructed record | Address | Equal bytes |
| --- | --- | ---: |
| .eh_frame_hdr entry | 0xc770bc | 8 |
| Shared CIE | 0x103d604 | 32 |
| FDE | 0x137f30c | 84 |
| .gcc_except_table LSDA | 0x3d13a4 | 77 |

[controls.py](controls.py) removes the subject from the parsed FDE
index, clears the cached frames and CIEs, then overwrites all 1,556 bytes
in a private copy. Repeating with both 0x00 and 0xcc recovers the same
text and four records. The unmodified image supplies the final comparison.
The controls reject 22 altered sibling sites, each missing fingerprinted
child, all 17 shifted bindings and a one-bit change at each of the 1,556
byte positions. They also check field type, addend, symbol and offset
at all 29 calls, missing and duplicate fields, redirections, a changed
branch, unwind destination, mask, operand and data changes.

## Storage ownership and bounds

Decoding the containing FDEs of E8/E9 references in .text gives one
direct caller at `0x5b579af`. No dynamic RELATIVE slot points to the
entry. Computed references remain possible. The 21 caller observations
include the kind 23 selection at `0x51d04d9` and the 248-byte table
copied to group offset 496 at `0x5b57acc`. The forwarder advances to
the same offset and transfers a 992-byte value. The store reads the
height at row +544. This ties the specialization to Storage's block
and receipts table. Names and Rust types are inferred.

* A fresh batch follows a monotonic clock read. When enabled, tracking
  uses a 32-byte entry. Tag 2 reads the prior height at +16. A stale
  height submits an empty batch. An equal height writes without
  increasing the count. A greater height increments with saturation.
* The accepted key uses the unit prefix and a big-endian u64. The
  [hub](../../../src/node115-db/src/db_hub.rs) maps kind 23 to `Eb`.
  A nonnegative writer word at table +72 selects UTC time and a
  borrowed height/value pair.
* The kind at +64 and mask `0x1c800000` choose named MessagePack for
  23, 26, 27 and 28. Both calls reach the
  [five-field encoder](../RE-011-evm-archive-rmp-5af60d0/).
  On failure the partial buffer and error payload are released.
  The put still receives an empty value.
* For an Empty tracker, `0x1fffe5` selects a new Span. Kinds 1, 3 and 4
  select First. Mask `0x1fe00000` destroys the batch without submitting
  in this case and includes kind 23. Whether this constructor enables
  tracking remains open.
* Submission passes the handle at +56 advanced by 16 to the database
  write. A returned error is discarded. Normal exit and unwind reach
  [row release](../RE-009-i3910-archive-row-release/). The layout uses
  observed strides 336, 40, 288 and 56. The
  [system transaction evidence](../RE-009-i3910-archive-system-drop/)
  constrains the +912 field. The row's full Rust types, archive wire
  semantics and atomicity across tables remain outside this comparison.

The two control graphs agree on 64 events, 104 edges, all 33 branch
flag producers and 42 selected instruction witnesses. [slices.py](slices.py)
follows 152 instructions from +229 to +940 in each body. The 650
syntactic paths comprise one allocation failure, one stale exit and
648 routes to the tracker update. These include infeasible combinations.
The analysis treats call outputs and clobbers symbolically and assumes
the stated memory widths. It does not execute native instructions.

| Same-build helper | Raw | Outside RELA | Placed | Unwind |
| --- | ---: | ---: | ---: | --- |
| Prefix 0x57c4620 | 216/240 | 208/208 | 240/240 | equal |
| Row key 0x57c48f0 | 210/244 | 200/200 | 244/244 | equal |
| Write 0x58287c0 | 318/373 | 301/301 | 373/373 | equal |

These existing helper comparisons use separate address hypotheses and
receive no additional credit. For the write, two PC32 references reach
compiler data with an ABS64 file pointer. The message and line 3195
column 9 agree. The remapped file name takes 64 bytes against 63 in the
node, so associated data still differs. Five other same-build child
bodies differ in compiler/node bytes. These are the tracker 1453/1625,
writer 20/477, serializer 38/533, IO drop 170/206 and row release
659/620. The last four include library or deliberately opaque call
boundaries. Identifying a callee does not establish equivalence of its
implementation or a linked archive.

## Reproduction

Use Linux x86-64, rustc 1.95.0 (59807616e), LLVM 22.1.2, GNU binutils,
libclang, Python 3 and Capstone 5.0.7. The locked Cargo crates must be
cached. Release ThinLTO, opt-level 3, overflow checks, eight final
codegen units, one LLVM thread and one Cargo job are set by the scripts.
Run from the repository root with the pinned artifact present.

```sh
set -eu
p=research/work-items/RE-009-i3910-archive-private-placement
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/compare.py"
python3 -BO "$p/controls.py"
mkdir -p work
w=$(mktemp -d work/archive-private-placement.XXXXXX)
for b in "$w/first" "$w/second"; do
    bash "$p/build.sh" "$b"
    bash "$p/test.sh" "$b"
    bash "$p/result.sh" "$b"
    python3 -B "$p/compare.py" "$b"
    python3 -BO "$p/controls.py" "$b"
    (cd "$b" && sha256sum ./*.o ./data/*.o ./ctl_result/*.o) > "$b.sha"
done
cmp "$w/first.sha" "$w/second.sha"
cmp "$p/unplaced.bin" research/work-items/RE-009-i3910-storage-dec24-block-write/bodies.bin
```

[offline.log](offline.log) records two fresh Boat 08 builds and a
separate Boat 09 checkout. An initial fixture compile failed because
the module declaration was missing. Restoring it for fixture builds
left all 59 extracted production objects unchanged. Both clean 08 runs
agree byte for byte on eight probe, 51 RocksDB and eight negative probe
objects. The 09 run reproduced the measurements. Seven compiler
symbol names differed. For fresh objects the comparator permits only a
bijective change of checkout-dependent RocksDB hashes and promoted-data
suffixes, preserving each anonymous item number. It prints both spellings.
Stored records replay exactly. Append `--emit "$w/measured"` to a
comparison with fresh objects to export a new capture.

[fixture.rs](fixture.rs) and [recorder.rs](recorder.rs) substitute an
in-memory batch recorder and one-field serializer in the test build.
Seven tests cover height boundaries, all 29 kinds, tracker states,
saturation, writer selection, discarded errors, unwind and a vacant
lookup. Three source changes deliberately break equality, the height
offset and named encoding. Each must fail its expected tests. The
earlier [vec! controls](rejected.json) retain two compiler records
for 1,340 and 1,355 bytes. Both emitted `handle_alloc_error` where
`raw_vec::handle_error` is required. Even the same-length control has
only 124 matching bytes outside compiler fields. Collecting the one
pair through an iterator supplies the expected allocation edge.
