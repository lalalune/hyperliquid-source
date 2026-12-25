# RE-009 #3910 · Does the archive forwarder's third write store the whole block?

Storage, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses with exclusive ends. The
[storage inventory](../RE-009-i3910-storage-function-inventory/) at
296054c7dd includes 0x5828a30 as a private caller-derived lead.
This packet identifies the operation and compares a Rust reconstruction.
**The compiled body is 23 bytes short. No window, denominator or gate change.**

## Ownership and observed behavior

[compare.py](compare.py) verifies FDE 0x137f30c, covering
0x5828a30..0x5828f7b, 1,355 bytes and 318 instructions. The body digest is
`b5ee41d8976300df897f28131df763d6aaffb603083bfad18ae286efd870049d`.
A scan for E8/E9 references across .text, followed by decoding their
containing FDEs, yields one direct caller. No dynamic RELATIVE slot in
the image points to this entry. Computed references remain possible.

At 0x51d04d9 the caller selects kind 23. At 0x5b57acc the constructor
copies that 248-byte table into group offset 496. The registered
[forwarder](../RE-009-i3910-archive-forward/) advances to the same offset
and copies a 992-byte value for the call at 0x5b579af. The supplied
height comes from row +544. This binds the operation to Storage's
height-to-block-and-receipts table. The outer event callback and the EVM
wire format remain separate. See the 21 caller instructions in
[records.json](records.json) and the full [disassembly](disassembly.tsv).

The following names and types are inferred from those transfers and the
Rust controls.

* The function samples a monotonic clock and creates a RocksDB batch.
  A tracker lookup, when enabled, uses 0x51eb190. The candidate models
  the 32-byte entry with Empty, First and Span variants. Only tag 2
  reads the previous height at +16. A stale height releases the 16-byte
  row pair and submits an empty batch. An equal height still writes the
  key. A greater height advances the count with saturation.
* If accepted, the key at 0x5828b78 uses the unit prefix and a big-endian
  u64. The [hub](../../../src/node115-db/src/db_hub.rs) maps kind 23 to
  `Eb`. A nonnegative first word at table +72 selects UTC time and
  0x4e3a980 with the height and borrowed row. Writer internals are open.
* Kind +64, the comparison with 23 and mask 0x1c800000 choose named
  MessagePack for kinds 23, 26, 27 and 28. The other defined kinds use
  compact encoding. Both calls at 0x5828c54 and 0x5828d26 reach the
  [five-field block encoder](../RE-011-evm-archive-rmp-5af60d0/).
  The success word is 0x8000000000000004. On failure the partial buffer
  and error payload are released and the batch put still receives
  an empty value. The put at 0x5828d8b uses slot 0x64e7398.
* After a put, an existing Span updates its last height and count. A
  First entry is unchanged. For an Empty entry the mask 0x1fffe5 selects
  a new Span. Kinds 1, 3 and 4 store First. Mask 0x1fe00000 destroys
  the batch without submission in this case. That branch includes kind
  23. Tracker activation for this particular constructor is unproved.
* The submit arm passes the handle at +56 advanced by 16 and the batch
  to 0x58287c0. A returned error is discarded. Normal exit and unwind
  both reach [row release](../RE-009-i3910-archive-row-release/) at
  0x57e3180. See the [system transactions](../RE-009-i3910-archive-system-drop/)
  for the independent +912 field evidence. This function establishes
  neither durability nor atomicity across the three tables.

## Independent Rust comparison

[archive.rs](archive.rs) and [table.rs](table.rs) adapt the MIT
[entry count](../RE-009-i3910-table-entry-count/) and
[sibling writes](../RE-009-i3910-storage-dec24-row-writes/) at bede88b5df.
The saturating count spelling follows the
[two-cmov study](../RE-006-i3915-twap-user-count/). The serializer,
writer and child release bodies are opaque call boundaries. Owned
fields constrain offsets and unwind, including the 336, 40, 288 and
56-byte strides. The quoted field names do not recover all internal
types or the tree variant of the precompile map.

The build uses the vendored rocksdb 0.21.0 wrapper and the existing
[bindings-only crate](../RE-009-node115-db-table-delete/rocks-sys/).
The static archive is never run. [unplaced.bin](unplaced.bin) is the
untouched compiler symbol. [placed.bin](placed.bin) applies only the
compiler's 11 PLT32 and 18 GOTPCREL fields, each four bytes, addend −4,
using S + A − P and the observed symbol-to-address hypotheses.
The comparison checks call opcodes, GOT RELATIVE addends, FDEs and
the dynamic unwind import. Hypotheses for opaque child symbols
do not establish that those child implementations match.

| Whole store at fixed offsets | Equal | Denominator |
| --- | ---: | ---: |
| Raw | 290 | 1,355 |
| Outside the 116 compiler field bytes | 277 | 1,239 |
| After placement | 295 | 1,355 |

The candidate has 310 instructions and 1,332 bytes. Examined independently
from each boundary, the first 232 and last 415 bytes agree outside their
respective 16 and 48 field bytes. The suffix starts at +917 in the compiler
and +940 in the node. These runs are diagnostics only. The fixed-offset
table gives no credit for moving the suffix.

The control graph collapses ordinary instructions and unconditional
jumps, and pairs inverted predicates with exchanged successors. Both
graphs contain 64 events and 104 edges, including 29 calls, 33 branches,
two exits and 11 protected call edges. All event labels and edges agree.
Of the flag producers, 32 of 33 are byte-identical. The value-capacity
test uses r14 in the node and r12 in the compiler. There are also 42
checked occurrences of literal instructions with unchanged operands.

The length difference prevented a byte comparison from establishing
whether the central register moves change the put arguments.
[slices.py](slices.py) traces static definitions and uses from the
allocation result at +229 through each exit to the shared tail. It
covers 152 native and 144 compiler instructions. Both sides have the
same 650 syntactic routes, including infeasible combinations. The
checks compare predicates, arguments, saved cleanup inputs and live
outputs on one allocation failure route, one stale route and 648
routes to the tracker update. The node spills the initial count flag
to rsp+4 and ORs in r13b. The compiler keeps the initial flag in r13b
and spills the later unsigned comparison to rsp+7. The IO error block
also moves ahead of the named encoder. Calls have symbolic outputs
and ABI clobbers. This bounded analysis assumes the stated field
widths and aliasing and does not execute native instructions.

The CIE after resolving the personality, the personality itself and
the exception type lists agree. The range differs, the 68-byte CFA
program differs at byte 40 (epilogue advance), and the 77-byte LSDA
differs in offsets and call-site ordering. The native LSDA starts at
0x3d13a4. Both have 12 call-site records. Raw frames are retained.

| Same-build helper | Raw | Outside RELA | Placed | Unwind |
| --- | ---: | ---: | ---: | --- |
| Prefix 0x57c4620 | 216/240 | 208/208 | 240/240 | equal |
| Row key 0x57c48f0 | 210/244 | 200/200 | 244/244 | equal |
| Write 0x58287c0 | 318/373 | 301/301 | 373/373 | equal |

No duplicate credit. The write check follows both PC32 operands to
compiler data definitions and the file pointer's ABS64 relocation.
The panic message and line 3195 column 9 agree. The remapped vendor
file name has 64 bytes, the node path 63. Their data differs.
The five open child comparisons in this build, in compiler/node bytes,
are the tracker 1453/1625, writer 20/477, serializer 38/533, IO drop
170/206 and owned row release 659/620. Prior separate probes of these
functions do not make this a linked match.

## Reproduction and controls

Linux x86-64, rustc 1.95.0 (59807616e), LLVM 22.1.2, GNU binutils 2.42,
libclang, Python 3.12.3 and Capstone 5.0.7. The locked registry crates
must already be cached. Release ThinLTO, opt-level 3, overflow checks,
eight final codegen units, one LLVM thread and one Cargo job.
Run from the repository root with the pinned artifact available.

```sh
set -eu
p=research/work-items/RE-009-i3910-archive-private
(cd "$p" && sha256sum -c MANIFEST.sha256)
w=$(mktemp -d work/archive-private.XXXXXX)
for b in "$w/first" "$w/second"; do
    bash "$p/build.sh" "$b"
    bash "$p/test.sh" "$b"
    python3 -B "$p/compare.py" "$b"
done
diff -qr "$w/first/data" "$w/second/data"
for f in "$w/first/"*.o; do cmp "$f" "$w/second/${f##*/}"; done
python3 -B "$p/compare.py"
python3 -B "$p/controls.py"
```

Two clean Boat builds agreed on all eight extracted probe objects and
51 RocksDB objects. A third build in a separate checkout reproduced
the measured bytes and frames. Its first exact JSON replay failed.
Only seven RocksDB and promoted-data symbol spellings changed. For
fresh objects the comparator permits a bijective change of their
compiler hashes and LLVM suffixes, preserving the anonymous item number.
It prints both spellings. Stored records replay exactly. For a fresh
capture append `--emit "$w/measured"` to a comparison with real objects.

[fixture.rs](fixture.rs) and [recorder.rs](recorder.rs) exercise only
independent Rust. The in-memory recorder and one-field number serializer
are excluded from the compared build. Seven tests cover big-endian
heights, all 29 kinds, tracker states, saturation, writer selection,
error paths, unwind release and a vacant lookup. Three source controls
change the equality threshold, height field and kind 23 encoding.
All fail the intended tests. [controls.py](controls.py) also rejects
damaged fields, redirects, branch inversion, misrouted unwind, operand
and data changes, and inconsistent checkout renaming.

[rejected.json](rejected.json) retains raw compiler records from two
earlier exploratory `vec!` builds. The 1,355-byte first/last variant
appeared to have the correct length but only 124 bytes agreed outside
the fields. Both called handle_alloc_error instead of raw_vec::handle_error.
The latter is required by slot 0x64df498 and tests the alignment word
before dispatching to 0x64df6b0 or 0x64df490. Collecting one pair now
gets this binding without an invented alias. The historical objects are
rechecked as negative controls and excluded from the clean build count.

[offline.log](offline.log) records the results. No node, database, chain
or public network execution. The next question is what surrounding Rust
instantiation preserves the count flag in the stack slot and places the IO
cleanup after the named serializer, while retaining the observed call fields.
