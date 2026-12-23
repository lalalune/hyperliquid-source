# RE-005 · #3907 · Ordered greeting integers and the seven growth calls

**Linux x86-64 node #115 only.** `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issue lalalune/hyperliquid-source #3907, serialization. Original checkout
`847db11145576bce72a6d590773ac9ff9b2f2e98`. At
`73eb63e2fdfedda0ee6f19f0279163ceaad502af` the two relevant registry shards,
input harness and interpreter still had an empty diff from that base.
All addresses are ELF virtual addresses with exclusive ends.

The [greeting writers](../RE-005-node115-serialization-vec-writer-twins/)
at 0x2cd6de0 and 0x5820410 and their fixed helpers were already placed
in `fp-serialization.json`. Both are Vec writers. The size passes are
0x2cd6aa0 and 0x58200f0. The [call audit](../RE-005-node115-serialization-call-target-closure/targets.tsv)
and live `dep-vendored-crates-01.json` still had **652/680** raw bytes for
the direct callee 0x2935e30. Can one working Rust application retain the
ordered parent and fixed triple while emitting that complete scalar and
binding all its calls? **Yes, 680/680 after conditional placement.**

[Candidate](candidate.json) replaces only `node115-w2-thinlto-2935e30`
in its existing foundation / vendored-crates allocation. It retains the
prior row. If accepted, the delta is **28 raw-equal dependency bytes**,
zero extra covered bytes, zero new windows and zero new first-party
credit. No registration or gate change. The old label identifies the
census match. This build uses the independent model below.

## Evidence

The call at 0x232b91a reaches the 1,305-byte parent. In outer kind 1,
loads from +24, +8 and +16 feed 0x2cd6fd5, 0x2cd6ff3 and 0x2cd7015.
In kind 0, the blob length and word at +152 feed 0x2cd6e5a and
0x2cd6eb9. The boxed branch at 0x2cd7176 passes the pointer at +32
to 0x2a01300. Six more calls write two words per record, followed
in each case by a 2,048-byte copy. All eleven sites use 0x2935e30.
The scalar takes the Vec at RSI, order at DL and value at RCX.

The [earlier record build](../RE-005-ser-a-greeting-records/) left
the scalar's displacement fields zero. The [ordered interpretation](../RE-005-i3907-ordered-varint-emulation/)
tested both orders against the fork. The [greeting interpretation](../RE-005-i3907-greeting-encode-emulation/)
tested growing from empty and pre-sizing. Previous #3907 pairs addressed
[deque sizing](../RE-005-node115-i3907-pair-a/) and
[decoder frames](../RE-005-node115-i3907-pair-b/). Here the executable
under test supplies the actual object sections for placement.

[verify.py](verify.py) takes the hash-pinned MIT `lib_enum_order.rs`
and `enum_order.rs` in the earlier writer harness. [fixed.rs](fixed.rs)
replaces a stand-in that wrote the number 2 with three concrete records.
Each record returns the block write result directly. The triple checks
all three and returns success. [ordered.rs](ordered.rs) implements all
four widths, including both byte orders, following the earlier record
model. Additional zero-sized and 2,048-byte reserve users keep the generic
allocation path live. The names, Rust source structure and compiler
partition are inferred. With the test driver in four units an exploratory
build gave a 594-byte triple, missing the return-pointer move. Eight
units put the triple and caller in separate objects and retain it.

| Function or data | Extent | Equal raw in object | Equal outside RELA | Equal after LLD |
|---|---|---:|---:|---:|
| Greeting | 0x2cd6de0..0x2cd72f9 | 1213 | 1213/1213 | 1305/1305 |
| Fixed triple | 0x2a01300..0x2a01555 | 549 | 549/549 | 597/597 |
| Ordered u64 | 0x2935e30..0x29360d8 | 652 | 652/652 | 680/680 |
| Ordered u32 | 0x2935c50..0x2935e2c | 456 | 456/456 | 476/476 |
| Fixed 32 | 0x2788120..0x2788198 | 116 | 116/116 | 120/120 |
| Reserve | 0x231e050..0x231e0de | 130 | 130/130 | 142/142 |
| Dispatch table | 0x60be64..0x60be7c | 0 | all fields | 24/24 |

[Records](records.json) preserve the compiler inputs' hashes, unmodified
sections, raw differences, ELF RELAs, link scripts after symbol expansion,
placed bytes, local and target instructions and external bounds. The
verifier checks full FDE sizes and compiler symbol extents. Only the
object diagnostic excludes the four bytes per RELA. Text has 44 PLT32,
six GOTPCREL and one PC32 with addend −4. The table has six PC32 fields
with their original case addends. Linked comparisons have no masks.
The target text file offset equals VA minus 0x1000.

The unplaced scalar and all seven relocation descriptors agree with the
[dependency census](../RE-002-node115-thinlto-wave2-census/census.json)
record 343. The fields at +310, +366, +422, +482, +538, +598 and +654
all reference one reserve symbol. The running probe has the scalar at
0x15730 and reserve at 0x247a0. [writers.ld](writers.ld) binds reserve
at 0x231e050 as an external and places the five complete writer sections
together. [growth.ld](growth.ld) separately places that same reserve
definition from the library object. Two links allow separate GOT origins.
LLD creates the memcpy import slot at 0x64df508 and the relative
handle_error slot at 0x64df498 with addend 0x141e264. The verifier
checks both dynamic relocations, the arithmetic for every operand and
the local executable's calls and switch entries. [scalar.bin](scalar.bin)
is the complete LLD output section. No node bytes enter the build.

## Behavior and controls

[cases.py](cases.py) uses the existing ordered interpreter rig and
`tools/x86_115.py` on the authenticated ELF. It constructs synthetic
in-memory records, interprets the actual calls through 0x231dc90,
and doubles malloc, realloc, memcpy and the allocation error exit.
[samples.rs](samples.rs) independently creates Rust values and writes
after prefix `d3 e5 17`. All **568** results agree byte for byte,
including lengths and capacities. [Vectors](vectors.tsv) keep small
outputs in full, hashes of larger ones and target allocation requests.
Intermediate requests are recorded on the target side only.

* 220 direct scalar cases cross 250/251, 65535/65536 and 2³² in both
  orders with 0–10 spare bytes. The greeting itself selects little endian.
* 290 kind-1 cases vary three fields with 0–28 spare bytes. Changing
  the interpreted load displacement at 0x2cd6fe8 from 8 to 16 changes
  exactly these 290 results.
* 58 boxed cases exercise all six scalar sites and all three copy and
  growth sites. A 250-byte blob needs 6,432 free bytes. Increasing it
  to 251 needs 6,435. With 6,434 free bytes and the three-byte prefix,
  the latter grows to 12,874. One extra byte prevents that growth.
  Each of the three fixture families reaches all seven scalar growth calls.
* Keeping the original two-width scalar with identical application and
  fixed-record source emits 291 bytes. Its **parent and triple object
  bodies stay identical** to the corrected build. It fails 110 scalar,
  232 kind-1 and all 58 boxed comparisons. For 251 little endian it
  writes `fd fb 00 00 00 00 00 00 00` instead of `fb fb 00`.
  Separately, flipping one bit in each of the 28 displacement
  bytes changes exactly one decoded reserve edge per trial.

## Reproduce offline

Linux x86-64, Python 3.14.10, Capstone 5.0.7, pyelftools 0.33, installed
rustc 1.95.0 (59807616e), LLVM and bundled LLD 22.1.2. Direct rustc,
edition 2021, optimization level 3, checked overflow, v0 symbols, one
embedded-bitcode library unit, eight consumer units and ThinLTO. No
Cargo dependencies. One CPU and serial builds. [offline.log](offline.log)
records the compiler commands, control and two identical measured builds.
Only the host probe runs. The target and both placed images remain data.

~~~sh
p=research/work-items/RE-005-node115-i3907-step2-b
w=work/i3907-step2-b
mkdir -p "$w"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" > "$w/replay.log" && cmp "$p/offline.log" "$w/replay.log"
~~~

Initial export used `--record` to read the original shard from the
base revision. Default replay checks the pinned prior row and original
census independently of HEAD and live registrations. The coordinator
owns repository-wide checks. No online PR queries or submissions.

## Limits

The successful paths use synthetic memory. Allocation refusal, the
other greeting variants and unwind identity remain outside this proof.
The vector and map bodies at 0x232d9e0 and 0x2702610 are external to
the link and stand-ins in the executable. The lower allocator and fatal
exit remain external. No vtable is needed for the measured calls.
The two supplied layouts establish conditional equality for six complete
functions, with no normalized-only or unmatched functions in that set.
Original layout, integration and full serialization identity remain open.
Next test whether the same application can retain these sections with
a matching 0x2702610 implementation in place of its map stand-in.
