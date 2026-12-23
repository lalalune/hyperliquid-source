# RE-006 #3915 • large perpetual and spot placements and their shared counter

Orderbook, Linux x86-64 node #115 only. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base commit `7f21f18d2f99514a8d8d5c84635931ecb883bada`.

One additional complete code window, **545 bytes at 0x23fcb20**, matches an
independent Rust build after placement, including the cold failure path.
The six placement engines below have **bounded behavioral evidence**. Their
instruction streams differ. No engine, removal helper, dependency, data or
progress gate is claimed by this packet.

## Reproduce

Run in the repository root on Linux x86-64 with its pinned #115 ELF and
offline Cargo dependencies, Python 3.12.3, Capstone 5.0.7, pyelftools 0.32,
Rust 1.95.0 (59807616e) and LLVM 22.1.2. These commands check committed
records. Adding `--write` to a Python command regenerates its packet outputs.
Run the engine trace before the static check when regenerating.

```sh
export PKT=research/work-items/RE-006-i3915-largeengine
export WORK="$PWD/work/largeengine"
mkdir -p "$WORK"
export TMPDIR="$WORK" CARGO_TARGET_DIR="$WORK/target" PYTHONDONTWRITEBYTECODE=1
python3 -Bu "$PKT/build.py"
python3 -Bu "$PKT/engines.py"
python3 -Bu "$PKT/static.py"
python3 -Bu "$PKT/fixtures.py"
cargo +1.95.0 test -j1 --offline --locked --manifest-path src/exchange/Cargo.toml --test whole_call_115 --test spot_call_115
(cd "$PKT" && sha256sum -c MANIFEST.sha256)
```

See [offline.log](offline.log) for actual output. Only independently built
Rust code runs natively. The Python [interpreter](../../../tools/x86_115.py)
reads the ELF as data. The [perp](../RE-006-node115-whole-match-call/replay.py),
[shifted](../RE-006-node115-engine-copy/copy_replay.py) and
[spot](../RE-010-node115-spot-whole-call/spot_replay.py) worlds provide synthetic
heap, stack, TLS and import slots. They stub allocation, free, realloc,
memcpy/memmove, memset, memcmp/bcmp, getrandom (123, 987) and a diagnostic
sink. No diagnostic occurred in the normal cases. Other invoked functions
are interpreted on the paths taken, with a three-million-step limit per call.
No node launch, network, live account data or external state is involved.

## Complete insertion counter

[build.py](build.py) compiles the MIT [counter source](../RE-006-i3915-insert-counters/lib.rs)
and its locked Cargo files in temporary directories. The smaller 288-byte
counters at 0x5919660 and 0x5919540 already have evidence in that packet.
For this specialization the second entry default is inline. Temporary
copies of indexmap 2.10.0, hashbrown 0.15.4, equivalent 1.0.2 and the
repository L1Map retain their licenses. Both IndexMap entry layers and
L1Map::or_default are forced inline. IndexMap::hash and RawTable::find
are kept out of line. The release profile uses ThinLTO, two codegen units,
overflow checks, opt-level 3, PIE, save-temps and LLVM inline threshold 80.

Without [seed.rs](seed.rs) the candidate is 543 bytes. Its tree insert has
specialized away the zero value argument at 0x23fcc8b. The real setup
operation inserts arbitrary counts, retaining this argument. Two fresh
builds reproduce the same `.text.low` STT_FUNC, nine RELAs, CIE and FDE.
All seven tests pass. The following order of placement is fixed before
comparing the candidate against the target body.

| Object offsets | Destination VAs in order | Basis |
|---|---|---|
| +33, +70, +b3, +fc | 2b6e540, 26fe6d0, 26f6bd0, 2db5950 | Same four calls in each sibling removal, +2e, +70, +ba, +114 from 23f6680 and 23f6a30 |
| +16e, +1ab | 26d8bf0, 24ba080 | Two existing complete rust-alloc insert_entry and insert_mut rebuilds in dep-rust-alloc-01 and -02 |
| +20b, +212, +21d | 5ee15f, 642faf0, 64df770 | Pending default at 2423be0 reached from removal, same bounds literal, base/src/l1_map/entry.rs line 64 column 17 and expect_failed slot resolving to 1680bd0 |

All offsets and addresses in this table are hexadecimal. For six PLT32,
two PC32 and one GOTPCREL operands, the script checks kind, instruction,
symbol, width, zero placeholder and addend −4. It writes signed
destination + addend − place at those exact four-byte fields. It never
copies a field from the destination body. [counter.json](counter.json)
contains symbol names, raw comparison, placement inputs, source and target
hashes and frame records.

* The 545-byte [object](object.bin) has 515 identical bytes before placement.
  All 509 bytes outside the nine fields agree. The [placed body](placed.bin)
  matches **545/545 with no masks**. Its SHA-256 is
  `b9354cb23c316ffd3be44588411fdaec4c91b51708c32957e02ba361228a526a`.
* The #115 .text FDE is [0x23fcb20, 0x23fcd41), 135 instructions. The
  object CIE (24 bytes) agrees at 0xca6ed8. Once the CIE back-reference
  and initial PC are placed, the complete 80-byte FDE agrees at 0xd08688.
  There is no LSDA for this function. Unwind bytes are outside the shard.
* Five decoded direct calls at 0x23e9f97, 0x23eba61, 0x23eebce,
  0x23f3c62 and 0x23fd16c reach it. All nine single-destination shifts,
  three malformed relocation lists and six non-relocation bit flips fail.
* RDI points to the 20-byte key, RSI holds a full u64 code and RDX is
  the exchange. Every insert saturating-increments the primary count at
  user value +32, via the map at +0x968. The comparison at 0x23fcbed
  selects exactly 10, saturating-incrementing +0xa68 then that user's
  count in the L1Map at +0xa38. Both tree and deque paths are reached.

This matches the caller. The source models only the primary counter field
with a 64-byte value. The actual out-of-line default at 0x26f6bd0 initializes
a nonzero tail. The fixtures check six leading zero words apart from the
count, 0xf6401a at +48 and bytes 00 00 00 00 00 02 00 at +56. Byte 63 is
left unobserved. No equivalence is inferred for the full value, referenced
data, GOT contents, callee bodies, original source code or compiler flags.

## Six placement engines

[static.py](static.py) checks contiguous Capstone decoding over each complete
.text FDE, branch boundaries and three signed i32 dispatches per engine
(one five-entry table and one four-entry table used twice). [static.json](static.json)
records VA to file offsets, body hashes, CIE/FDE/LSDA addresses, tables,
observed dispatches and E8 xrefs validated by decoding forward from each
covering FDE. Its caller search excludes indirect calls and code outside
those extents. [calls.tsv](calls.tsv) preserves all 1,179 call encodings,
referents and observed site counts in the engines and two outlined link
bodies. A dash marks an outline outside the per-engine trace. Counts below
use the pre-existing whole-call scenarios, excluding the new direct fixtures.

| Market | Wrapper | Engine VA | FDE bytes | Observed instructions / decoded | Observed call sites / decoded |
|---|---|---|---:|---:|---:|
| Perp | 23ea310 | 23ebea0 | 19,413 | 2,288 / 3,585 | 101 / 201 |
| Perp | 58fc770 | 5901dd0 | 16,153 | 1,950 / 2,996 | 89 / 185 |
| Perp shifted | 5900070 | 5909b30 | 16,153 | 1,950 / 2,996 | 89 / 185 |
| Spot | 23e88a0 | 23f0a80 | 18,899 | 1,560 / 3,417 | 72 / 202 |
| Spot | 58fe4d0 | 5905cf0 | 15,921 | 1,450 / 2,874 | 68 / 189 |
| Spot shifted | 58fabd0 | 590da50 | 15,921 | 1,450 / 2,874 | 68 / 189 |

The two smaller perp bodies differ at 565 bytes across 95 direct call
displacements, 128 RIP-relative operands and 18 exchange fields. For spot
the corresponding counts are 602 bytes, 91, 148 and 8. Every exchange
field difference is +0xb70, starting at +0x7c0 or above. Instruction
offsets, sizes, mnemonics, direct branch destinations relative to entry
and relative table order agree within each smaller pair. No normalization
is credited as identity. The large pair uses the unshifted layout in these
worlds.

### Inline and outlined paths

For resting orders the two smaller perp engines call 0x5911890 and the two
smaller spot engines call 0x5911b30. Each outline covers 663 bytes. The
large engines contain the corresponding decision and calls internally.
The following decoded steps, source location and replay order support this
inference about inlining. They do not identify the original compiler pipeline.

| Decision or call site | Large perp | Large spot | Perp outline | Spot outline |
|---|---|---|---|---|
| Refresh level | 23ee8fd | 23f39be | 5911929 | 5911bc9 |
| No priority if flag differs from 1 | 23ee916 | 23f39cf | 5911937 | 5911bd7 |
| Priority map range | 23ee95f | 23f3a15 | 591196e | 5911c0e |
| Next entry | 23ee96c | 23f3a22 | 5911978 | 5911c18 |
| Fall back if absent | 23ee974 | 23f3a2a | 591198a | 5911c2a |
| Ordinary link | 23ee9ca | 23f3a7a | 59119d1 | 5911c71 |
| Prioritized link | 23eea45 | 23f3af1 | 5911a3f | 5911cdf |
| Source Location reference | 23eea50 | 23f3b01 | 5911a48 | 5911ce8 |
| Priority map insert | 23eea6a | 23f3b18 | 5911a67 | 5911d07 |

All four Location references resolve to `l1/src/book/book/impl_insert_order.rs`
line 537 column 45. An absent next entry uses the level's optional cursor
at +0x20/+0x28. The ordinary link initializes the cursor when absent.
The link targets are 0x23cd2d0 and 0x23cd700 in the large engines,
0x58df360 and 0x58df790 in the outlines. Each observed link passes book
+0x118 in R8. The larger engines subsequently call the same 0x23fcb20
counter at 0x23eebce and 0x23f3c62.

Other differences include two 20-byte key comparisons and calls of
0x26dc590 in each large engine, followed later by 0x243cc80. Each smaller
engine instead has three calls to 0x51d3200. Two perp and one spot lookup
sites in the large engines multiply by 0xf1357aea2e62a9c5, rotate by 20
and call 0x26f5c10. The smaller engines call 0x4ef4010. The site mapping
is consistent with different inlining of tree and hash lookups. The
complete semantics of those callees are outside this comparison.

At 0x23f1e88 the large spot engine uses R13 for a 0x246-byte copy. The
smaller engines call via the GOT at 0x59071b5 and 0x590ef15. The spot
trace checks all eight copy sites in each variant against the memcpy slot
at 0x64df508 and their actual lengths. Across 321 calls the ordered
lengths agree. Register-indirect labels describe only the paths observed.

### Replay

[engines.py](engines.py) drives each specialization through its own wrapper,
checking every output line against the existing exchange vectors and
checking selected internal events against the other two runs. Events include
case and operation markers, order arguments, link cursors, add/removal keys
and codes, selected maker, effects, size and queue entries and spot copies.
[engines.json](engines.json) records the full interpreted callee sets,
stub totals, engine branch and call edge counts, ordered event hashes and
inactive cursor histograms. For stubbed calls the interpreter returns the
continuation PC. The ledger resolves actual static referents separately.

* Perp matches 85 sequences, 790 operations, 10,447 lines and 3,047
  observations per variant. Counts include 647 engine entries, 179 maker
  steps, 140 effects, 308 links/adds and 150 removals. The large wrapper's
  cancellation entry is 0x23cdb30. Whole replay, including setup, uses
  6,649,360 interpreter steps versus 6,690,229 for each smaller variant.
* Spot matches 35 sequences, 168 operations, 1,980 lines and 1,055
  observations per variant. Counts include 167 engine entries, 78 legs,
  106 links/adds and 35 removals. Whole replay uses 1,163,155 interpreter
  steps versus 1,182,138 for each smaller variant.
* The Rust exchange integration tests report 11/11 whole-call and 2/2
  spot-call passes, including corruption controls. These suites share the
  existing vectors. They also contain tests outside the six selected entries.
* A negative result came from comparing the raw cursor payload even with an
  absent tag. This failed on the first perp placement (large 0xa5a5a5a5a5a5a5a5,
  smaller zero). Only the tag and its active value are compared. The
  histograms preserve discarded payloads. The larger perp execution also
  made 17,350 copy-stub calls versus 17,490 in each smaller run. Matching
  observations do not establish identical memory activity or performance.

## Code 10 and priority differential

The existing vectors observe only code zero and have no spot priority
range calls. [fixtures.py](fixtures.py) and [model.rs](model.rs) close
that specific test gap. The Rust model uses BTreeMap for primary counts,
the repository L1Map for the selected and pending maps and a Vec for
one active price level. It compares fill bid/ask IDs, sizes, insertion
journal successor, live order sequence, user, quantity, bid, code, all
three counter views, both map representations and pending key sets. An
additional state walk checks the book's links, quantities and maps.

| Layout | Add | Perp remove | Spot remove |
|---|---|---|---|
| Large | 23fcb20 | 23f6680 | 23f6a30 |
| Small | 5919660 | 59138d0 | 5913430 |
| Small shifted | 5919540 | 5913680 | 5913b20 |

The [inputs](input.txt) yield 296 [observed states](states.txt)
per layout. The independent Rust output and all three ELF observations
have SHA-256 `321a90f5f4fc139b7b6130271b074aead0709545e986e09f9ec9d6f8790fcca4`
before compression. Reproduction leaves the raw streams under
`work/largeengine/{input,large,small1,small2,rust}.txt`.

* 80 direct adds, 118 direct removals and two manual count initializations
  cover 0, 9, 10, 11, 266 and u64::MAX codes, missing keys, duplicate
  tags, count saturation and 70 owners sharing 19 leading bytes. The
  selected map promotes on key 65 at state 83. It remains a tree after
  shrinking to 31 and demotes at the next entry (state 130). The pending
  map promotes at state 155. Both tree and deque removals are observed.
* The large removal ABI is exchange in RDI, user pointer in RSI, pending
  key in RDX, code in RCX. Primary counts decrease if positive, leaving
  zero-valued primary entries. On code 10 the total also decreases if
  positive and an occupied selected entry is removed for counts 0 or 1,
  decremented otherwise. Even missing users produce a pending entry at
  exchange +0x9f8, with a deduplicated ordered (tag, key) pair, tag 0 for
  perp, 1 for spot. A pending tree node stores its count at +0xba and
  child links from +0xc0. The first decoder attempt omitted the link
  alignment and halted on unmapped synthetic memory.
* 48 perp and 48 spot placements per layout use directly supplied
  descriptors, with code at +0x48 (resting slot +0x68), price 50,000,
  both sides, ordinary GTC, positive ALO priorities and the exchange
  priority flag at +0xa70 enabled. The same field is +0x15e0 in the
  shifted variant. There is no time advance, expiry or child order. This
  bypasses admission wrappers, so external reachability is unresolved.
  Priorities 5, 7, 7 place IDs 100, 101, 102 into order 101, 102, 100
  with the two later inserts naming 100 as successor. A half-fill
  retains both selected counts. Finishing 101 removes its selected count.
  The last taker empties the level. States 207–212 and 255–260 preserve
  these results for the two markets.
* At state 228 the initial model printed the
  maker first (100), but the first fill ID was the bid-side taker (103).
  Both IDs are now checked in bid/ask order. The first raw target and
  Rust hashes were `d186ac6bf642d6c6a9f70001c447f0718a833403e100d40095a38341795e298d`
  and `857be6e8076e8289868e318e00944f9e512c5fd447ac7a0b5578a4c48b7b0bf6`.
* Seven single-branch inversions in interpreter memory cause five output
  differences and two halts on missing successors. Six independently
  compiled Rust mutations change the expected output. The first attempt
  at wrapping all three counters broke the precondition of the second
  manual seed. The retained wrap control isolates the primary count so
  every mutant completes all 296 states.

## Remaining scope

The three-valued layout comparison covers only these synthetic inputs.
Code 10's domain meaning, untouched paths, other pending tags, original
concrete types, unwind behavior and complete exchange equivalence remain
open. A preliminary Rust experiment with a larger explicit primary
payload produced a 594-byte insertion caller. Preliminary removal builds
produced 560/563 bytes at LLVM threshold 80 against 939/974-byte target
extents. No aligned comparison or byte credit is assigned to those
experiments. The next question is whether the two removal callers can
be rebuilt with their observed tree, deque and pending-set paths inline.
