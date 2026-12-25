# RE-005 #3907 · One header encoder for the tuple and the 400-byte rows

Component `serialization`, issue [lalalune/hyperliquid-source #3907](https://github.com/lalalune/hyperliquid-source/issues/3907).
Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Original checkout `847db11145576bce72a6d590773ac9ff9b2f2e98`.
The shared checkout reached `73eb63e2fdfedda0ee6f19f0279163ceaad502af`
during the work. The compared shards, input harnesses and static interpreter
were unchanged. New Rust and verification code are MIT. All target addresses are ELF VAs with exclusive ends.

## Question and result

The [relocation audit](../RE-005-node115-serialization-relocation-audit/README.md)
left open whether Rust actually merged Header376 and Header376Niche in
the [wave 1 build](../RE-005-i3907-serialization-size-encoders-wave1/).
**They stayed separate.** Its 289-byte tuple already matches 265/265
fixed bytes. On a fresh locked build, the two header calls actually
reach different 78-byte bodies at local VAs 0x129c0 and 0x12c20.
Their distinct per-type counters and tags are harness devices. Assigning
both relocations the same destination hid this difference.

[app.rs](app.rs) uses the same 376-byte Prefix in all three positions.
Its first word carries the Vec capacity niche, so the optional occurrence
needs no separate type. One rustc link now has the same **single**
167-byte count routine at local VA 0x124f0 behind the two tuple calls
and the row loop. This resolves the disputed call sharing in a working
model without assuming linker folding.

Both leads were already registered. The live sharded registry had 192
first-party serialization windows and 101,429 bytes. [prior.json](prior.json)
pins the eight relevant source slices checked against #115. The [previous
pair A](../RE-005-node115-i3907-pair-a/) concerned deque overflow and
[pair B](../RE-005-node115-i3907-pair-b/) decoder unwind. The [loaded
row cleanup](../RE-008-i3926-loaded-row-cleanup/) addressed the read side.
No new windows, registrations, candidate rows or gate credit.

## Observations

* 0x5823210 calls 0x581dc30 at 0x58232a9. At 0x581df78 the latter calls
  0x4fb64c0. The tuple passes first pointer +16 at 0x4fb64df. After
  comparing zero against the word at +392, JNO at 0x4fb64fc selects the
  present arm except for 0x8000000000000000. Both arms charge one byte.
  The present arm passes +392 at 0x4fb655c and +768 at 0x4fb657b.
  Second pointer +16 goes to 0x5b56f70 on success.
* 0x4e49c13 and 0x4e49cb5 reach 0x5823bc0. Its calls at 0x5823c16 and
  0x5823c9c reach the size and write loops over 400-byte rows.
  At 0x5b5750a the size loop passes the row base to the same 0x58292c0.
  Its trailing shared-buffer vector has pointer/count at +384/+392.
* At 0x58292c0 the four loads from +304 through +367 and address +368
  form a temporary view, followed by a call using the original base.
  The write loop builds that view inline before 0x5b572ea and passes the
  base at 0x5b57307. The model explicitly selects this inlining difference.
  Layout assertions constrain the projection. Original types remain unknown.
* The [earlier wrapper](../RE-005-node115-serialization-encode-to-vec/)
  used an opaque vector method. Here both calls reach the co-built row
  loops. The write loop at 0x5b57370 and the wrapper at 0x5823d55 also
  call the same application copy of the measured reserve routine.
  The two overflow Locations remain distinct at local 0x50760 and 0x50778,
  corresponding to 0x64b0ef0 and 0x64bcb78. Both reference the same
  37-byte path at local 0x4a2d, target 0x439c31, line 78 column 9.

## Comparison

[verify.py](verify.py) checks complete .eh_frame ranges and instruction
boundaries. [records.json](records.json) retains raw objects' text, actual
host-linked text, symbol and RELA records, placements, target digests,
caller bytes, prior failure and controls. Host equality compares bytes at
the ordinary Linux link layout. All six host bodies agree outside their
relocation fields. The 167-byte callee belongs to consensus and the
142-byte reserve helper to alloc. The other four belong to serialization.

| Complete #115 interval | Size | Object equal | Host equal | Fixed equal | Placed equal |
|---|---:|---:|---:|---:|---:|
| 0x4fb64c0..0x4fb65e1 | 289 | 269 | 266 | 265 | 289 |
| 0x58292c0..0x5829367 | 167 | 161 | 159 | 159 | 167 |
| 0x5b57470..0x5b5761d | 429 | 407 | 409 | 405 | 429 |
| 0x5b571f0..0x5b5746e | 638 | 611 | 613 | 610 | 638 |
| 0x5823bc0..0x5823da4 | 484 | 457 | 454 | 448 | 484 |
| 0x5963a10..0x5963a9e | 142 | 132 | 132 | 130 | 142 |
| Total | 2,149 | 2,037 | 2,033 | 2,017 | 2,149 |

Unplaced results are 0 raw-equal, 6 relocation-only, 0 unmatched in
this set. Conditional placement gives 6 raw-equal. The fixed mask excludes
exactly 33 four-byte zero operands, 21 PLT32, 10 GOTPCREL and 2 PC32,
all addend −4. The verifier checks each local linked operand against its
symbol, GOT relocation or PLT import. Separately it calculates S+A−P
from the specified symbol VAs, GOT slot VAs and Location VAs. No target
bytes enter compilation or placement. No mask after placement. The image
layout and external assignments are supplied. This is a conditional
calculation, with a real host link for the sharing test. No vtable calls
occur in these windows.

## Evidence

Change types: non-ui

Proof of change: The old pair has two linked header targets. In the
joint build, tuple operands +32 and +157 and size-loop operand +155
resolve to one symbol and address. Redirecting only +157 breaks this
check while preserving all fixed bytes. Flipping one low bit in each
of 132 operand bytes individually breaks the relevant binding.

Test results: Two fresh serial builds gave identical measured records.
[behavior.py](behavior.py) compared 21 synthetic cases against static
instruction interpretation using tools/x86_115.py. Only the separately
compiled Rust fixtures and mutants run with the system allocator.
No captured execution. Ten tuple cases check size and overflow, including
three failures on the tag with an initial counter of usize::MAX−2.
Eleven wrapper cases check exact allocated capacity and every output byte.
None gives 00, present empty gives 0100. Counts 250/251 and shared
payload lengths 250/251 and 65535/65536 exercise both width transitions,
including two references to the same allocation. Treating the empty
optional header as absent fails case 1. Skipping the first shared
buffer fails cases 12–20, all indices zero-based.

Runtime logs: [offline.log](offline.log) records the exact replay and
results. Run from the repository root on Linux x86-64 with Python 3.14.10,
Capstone 5.0.7, pyelftools 0.33, installed Rust/Cargo 1.95.0
(59807616e) and LLVM 22.1.2.

~~~sh
p=research/work-items/RE-005-node115-i3907-step2-a
w=work/i3907-step2-a
mkdir -p "$w"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" > "$w/replay.log" && cmp "$p/offline.log" "$w/replay.log"
~~~

[build.py](build.py) copies the historical wave 1 sources and lockfile
to scratch for Cargo release, offline, locked, one job. For the new
direct-rustc test it adapts the MIT wrapper model with configuration first,
an inline vector writer and the four-width usize primitive from the
[record writer](../RE-005-node115-serialization-block-record-writers/).
The size addition is remapped to the observed source coordinate. The
original jemalloc ABI shim is used only in the link probe. Edition 2021,
opt-level 3, checked overflow, v0 symbols, embedded-bitcode rlibs, ThinLTO
with 16 application units, one CPU and one linker thread. Input hashes
are checked by record replay. Initial export used `--record`. A clean default replay reproduced the
records and log exactly. The
coordinator handles the repository make checks. PR state was unavailable
offline. No external submission or shared-file edits.

## Limits

The four boundary codecs use synthetic varints for the view byte, leading
vector length, extra word and second vector length. The interpreter
models those same external calls plus malloc, memcpy and panic. The
compared logic is the framing, shared header routing, size charges,
buffer iteration and allocation. No complete protocol payload claim.
The local size varint, write varint and finish_grow have extents
149/644/156 versus 180/640/233 in #115. They remain unmatched in this
build and outside the six compared windows. Panic runtime, unwinding,
the full allocator, original type identity and whole-component identity
remain open. Next test whether the two length primitives can retain
their internalized call convention alongside these six bodies.
