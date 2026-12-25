# RE-006 #3915 · Removing a resting, trigger or trailing order

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Starting commit `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Component `orderbook`. This packet follows the
[linked cancellation loops](../RE-006-i3915-linked-cancel-loops/README.md)
through the two internal finalizers and their reciprocal-link removers.
The replay uses the L1Map source and comparison reader from
`6f1628e49f4ed8b7069be7ae845d3c427ec3b7e0`. Their hashes also match
`396e2879b6c1af7191b945402737bfc8f1b31805`. At that revision a scan of
all 1,535 code shards and the inline records found two registered peer
functions and no overlap for the two cancellation finalizers.
No component gate requested.

## Results

ELF virtual addresses, end exclusive. The first column names the calling E8 site.
Instruction counts include alignment NOPs inside each FDE. Visits are the union
of regular and unwind replays. The last column counts distinct call sites.

| Caller | Full #115 FDE | Native bytes | Rust bytes | Result | Instructions visited | Calls visited |
| --- | --- | ---: | ---: | --- | ---: | ---: |
| `0x23cdf16` | `0x23ce3e0..0x23d05fa` | 8,730 | 8,485 | unmatched | 1,585 / 1,730 | 72 / 90 |
| `0x23ce383` | `0x23d0600..0x23d278a` | 8,586 | 8,500 | unmatched | 1,561 / 1,709 | 71 / 88 |
| `0x23ce773` | `0x23d4140..0x23d4784` | 1,604 | 1,604 | raw after placement | 352 / 372 | 8 / 10 |
| `0x23d09a7` | `0x23d3af0..0x23d4134` | 1,604 | 1,604 | raw after placement | 352 / 372 | 8 / 10 |

Two raw matches after placement, zero normalized-only, two unmatched.
The 3,208 placed bytes use no masks. The other 17,316 target bytes have
no aligned-byte metric. The two Rust finalizers have 1,731 and 1,724
instructions, 88 and 87 call sites and 101 and 98 ELF relocations.
Their sizes, call shapes and cleanup code differ. No credit for their extents.

The [new shard](../../byte-windows/ob-unlinks.json) contains only those two
extent mismatches. The [peer candidates](replacements.json) retain the two
existing IDs from [book-links](../RE-006-node115-book-links-exchange-copy/).
That packet already qualifies both unlinked functions, 1,562 raw equal bytes
per FDE. Placing this build's operands resolves the 42 differing bytes per
FDE. These rows now replace the unplaced versions under their original IDs.
The [recursive cancellations](../RE-006-i3915-cancelcalls/replacement-candidates.json)
at 0x23cdb30 and 0x23cdf70 use the same placement check against the
earlier objects and their 28 bindings. Together these four substitutions
add 84 + 102 raw equal bytes without adding any intervals. The original
compiler objects and all earlier relocation comparisons remain available. The independent analysis and placement complete before the
optional comparison to the earlier unlinked objects and all 24 destinations.

[comparison.json](comparison.json) binds the full input digest, file offsets,
CIE/FDE addresses, LSDA rows, caller bytes, all 198 call instructions,
GOT/PLT slots and helper hashes. The bounds come from `.eh_frame` and an
independent exact-start lookup. Both Capstone and the repository decoder walk
the complete extents and agree on every instruction boundary. Every direct
jump lands on a decoded instruction. For register calls, the RIP-relative
load and its register identify the imported slot. For each observed call the
interpreter destination must agree with this ledger. The first FDE ends six
bytes before the next start.

## Observations

The callers at `0x23cdb30` and `0x23cdf70` pass the book, OID, 20-byte
user address, exchange context, output vector and reason in RDI, RSI, RDX,
RCX, R8 and R9B. The low byte of RAX supplies success. The names in
[peer.rs](peer.rs), [lib.rs](lib.rs) and [display.rs](display.rs) are
inferences from the loads, stores, callback arguments and event contents.

* A one-key OID index compares directly. Longer indexes use a wrapping
  multiply by `0xf1357aea2e62a9c5`, a 20-bit left rotate and `0x26f5c10`.
  Hits address 272-byte slots. Vacant slots, out-of-range indices and
  mismatched user bytes stop the link lookup. On an index miss the lookup
  tries the user at book +0xe8 and the trigger map at user entry +0x20.
  Both ring and B-tree representations occur in the tests. The fallback
  order core starts at +8 for the tag-2 variant and at +0 otherwise.
* The finalizer copies the children vector before clearing reachable
  children's parent tags. The peer remover reads and clears +0x20 in the
  first core. If a peer exists, it looks it up and clears the peer's tag
  even if it previously named another OID. In the first copy the stores
  are at `0x23d4474` and `0x23d4741`. The finalizer then takes the parent
  link at +0x10 and removes every occurrence of the canceled OID from that
  parent's child vector, keeping surviving IDs in order. Test `linked`
  exercises nonadjacent duplicates, a missing child and an asymmetric peer.
  Test `trigger_reverse_tree` traverses both large maps in the reverse direction.
* The user entry can be created on a miss. Trigger removal at
  `0x23cf295` or `0x23d14c5` takes precedence over resting removal when
  both maps contain the key. Resting removal updates the OID and client
  indexes, level head/tail, queue and priority entries, slab free list,
  quantities and active set. The two user client indexes are checked
  independently, including repeated client IDs. A missing active-set entry
  skips the count callback. The book underflow path calls `0x4524e40`
  through `0x64e4ea8` with `impl_sz.rs` line 9 before storing zero.
* The resting path appends tag 2, action 3 before repairing neighbors.
  Both paths append tag 3 with marker `1 << 63`, a 168-byte display row,
  optional builder payload, clock at +240, owner at +252 and reason at
  +272. Event strides are 696 and 712 bytes. Broken predecessor and
  successor fixtures retain the first event and earlier mutations. The
  two unwrap locations identify `book_orders.rs` lines 137 and 145.
* The display row chooses children differently from the link edits.
  A user-scoped trigger wins when the same OID also appears in the slab.
  Fallback to a resting child uses the OID without another owner check.
  The two repeated IDs in `foreign_child` produce two rows, and the
  foreign child's stored parent stays intact. In `trigger_conflicting_child`
  the resting child loses its parent, the trigger keeps its parent and
  both displayed children are trigger rows. Both markets confirm these
  distinctions. This extends the [child collector evidence](../RE-006-i3915-children/).
* The count sites dispatch to `0x23f6680` or `0x23f6a30`. In the
  `partial` cases, perpetual release through `0x64e5a48 → 0x4487db0`
  receives original quantity 500 in R9 after 250 filled. Spot release
  through `0x64e5a50 → 0x3c0daf0` receives remaining quantity 20,000
  after 20,000 of 40,000 filled. Trigger cancellation omits perpetual
  release. The spot trigger case passes price 49,000 and quantity zero.

## Independent Rust and placement

The Rust implementation uses the repository's MIT
[L1Map](../../../src/node115-base/src/l1_map.rs), the vendored IndexMap
2.10.0, hashbrown 0.15.2 and equivalent 1.0.2, preserving their licenses.
The row projection adapts [perpetual rows](../RE-006-i3915-perp-rows/),
[trigger rows](../RE-006-i3915-trigger-row/) and
[spot status](../../../src/exchange/src/spot_status.rs).
The OID map follows [the slot-map evidence](../RE-006-slot-map-4e37a10/).
The only shared implementation of the peer remover is included directly
in the tested finalizers. Static layout checks cover each consumed stride.

[compare.py](compare.py) compiles the real crate to ELF objects without a
node link. Baseline code generation with unmodified dependencies emits a
1,903-byte peer function and 9,066/9,111-byte finalizers. Lowering the inline
threshold also left a 1,608-byte peer with different trigger-ring capacity
reloads. The selected experiment keeps three IndexMap core calls
(`get_index_of`, `swap_remove_full`, `pop`) out of line via inline hints
only in a temporary source copy. It uses 8 codegen units with PIE, optimization
level 3, checked arithmetic, inline threshold 400, cold call threshold 900
and import limit 1,500. The two fresh builds agree on extracted function and
object symbol bytes and relocation lists. Cargo tests use unmodified dependencies.

[bodies.bin](bodies.bin) retains the unlinked symbol extents, including the
same generic peer instance for each comparison. Its raw equality is 1,562
of 1,604 bytes per peer. All 1,556 bytes outside twelve four-byte RELA
fields agree. [placed.bin](placed.bin) contains the results of applying
`S + A - P` to those fields with addend −4. No peer operand supplies a
destination. The two separately decoded finalizers must independently
agree on all six inputs below. Each is used twice per peer.

| Rust operand | Kind | Evidence outside both peer FDEs | Destination |
| --- | --- | --- | --- |
| OID index | PLT32 | `0x23ce497`, `0x23d06c9` | `0x26f5c10` |
| byte comparison | GOTPCREL | `0x23ce566`, `0x23d0798` | `0x64dfb50`, imported memcmp |
| user ring | PLT32 | `0x23ce61a`, `0x23d084a` | `0x24c6ea0` |
| trigger ring | PLT32 | `0x23ce701`, `0x23d0932` | `0x24c68e0` |
| location | PC32 | `0x23d0459`, `0x23d25fc` | `0x644ac08`, IndexMap map.rs line 762 column 26 |
| bounds panic | GOTPCREL | `0x23d0469`, `0x23d260c` | `0x64df620 → 0x1680cbf` |

The emitted 244-byte OID lookup verifies against the
[prior IndexMap placement](../RE-002-node115-indexmap-wave4-link/).
The object also emits the 455-byte user and 308-byte trigger
`VecDeque::binary_search_by` specializations. The former agrees after its
five memcmp fields are placed, the latter directly. The user wrapper is a
five-byte tail jump. The separate trigger wrapper inlines the loop into
310 bytes and differs. The peer placements bind these roles to the
corresponding independently verified search implementations in the node.
This is a selected-function placement claim. The wrappers, dependency
version graph and original absolute source paths remain unresolved. All
24 one-unit destination changes and 3,112 single-bit body mutations were
detected, including immediate and control-flow changes.

## Differential evidence

[target.py](target.py) reads the digest-checked ELF as data through
[the offline interpreter](../../../tools/x86_115.py),
[perpetual fixtures](../RE-006-node115-whole-match-call/replay.py) and
[spot fixtures](../RE-010-node115-spot-whole-call/spot_replay.py).
No captured executable is launched. Placements populate the synthetic
book. Dedicated cases then introduce links, trigger variants, alternate
map representations, errors and corruptions. Ordinary helper calls follow
the target code. Allocator operations, libc memory operations, deterministic
seeds and logging use the existing offline model.

[vectors.txt](vectors.txt) contains 269 before/expected pairs, 136 perpetual
and 133 spot. [differential.rs](differential.rs) reconstructs and roundtrips
each input before invoking Rust. It compares the return category, count and
release arguments, underflow indication, event fields, displayed number bits,
strings, recursively rendered children, builder contents and book projection.
The snapshots preserve index iteration order, active sets, free links, level
chains, quantities, priority queues, user and trigger maps and both client
indexes. Synthetic boundary cases cover zero, the largest signed price, the
next price, reason 255, an absent level, slot reuse and preallocated journals.
The inputs also exercise all eleven kind tags in resting and trigger rows.

The earlier renderer reused the owner-checked slab-first lookup order.
[before-children.log](before-children.log) preserves all four event mismatches
from a 67-case expansion run (the 32 `EXTRA` cases per market and the three
perpetual group controls). The corrected renderer passes those comparisons
alongside all 165 original fixtures. Only the out-of-line renderer changed
in the Rust implementation, leaving all four selected code bodies unchanged.

[before-deep.log](before-deep.log) records the previous 229-case run and
the earlier combined-command timeout, followed by successful independent
checks. Forty additional cases cover active-set misses, a 14-order active
set, tree searches on either side of a missing level or owner, a missing
trigger parent and a three-node trigger map. The latter has root key 222,
six keys in each leaf and no allocated child vectors. Removing left, root
or right keys and searching for a missing key also exercises demotion.
Spot trigger and trailing release failures unwind after the closed event.
Perpetual cancellation of the same inputs returns successfully without a
release callback. The four compiled object hashes are unchanged.

The first `outer_miss_right` input overwrote the physical start of the
ring instead of its live head. That left the intended missing owner present.
[before-owner.log](before-owner.log) records the earlier run and the full
fixture differences. Selecting the live row and checking the resulting
tree key before replay now forces the right-side miss in both markets.
This adds witnesses at `0x23ced69` and `0x23d0f98` and removes the count
callback in both cases. The owner is created with an empty active set.

[execution.json](execution.json) records 917,081 interpreted steps, 150
distinct helper entries, 159 of 198 static call sites and the visited
instruction addresses. Returns comprise 210 successes, 18 misses and 41
unwinds. On panics and injected failures at the observed call sites,
the interpreter transfers a synthetic exception to the actual LSDA landing
pad. It follows cleanup until the matching exception reaches
`_Unwind_Resume`. The harness checks 68 owned core buffers and two queue
allocations leave the live allocation map. The Rust tests catch panics
and compare partial state. Test-only hooks inject failures at count,
release, event growth, level aging, underflow reporting, level removal
and level destruction. In the last case the target takes the landing pad
at `0x23d04a5` or `0x23d2648` from the call to `0x242a9d0`. Empty and
allocated queues take different paths. A nonempty capacity invokes the
deallocator before the order's core buffers are released. The Rust test
injects this failure after taking ownership of the removed level and
before normal destruction.
This models the exception transfer and exercises the real cleanup code.
The OS unwinder and allocator failure machinery are outside scope.

[controls.json](controls.json) retains all 455 conditional branches.
For each of 451 reached sites, its first dynamic decision was inverted
once on its first witness. 134 projections changed, 110 cases hit a
fixture or interpreter rejection and 207 projections were unchanged.
A rejection is recorded separately from an observed output difference.
A surviving control on one input gives no general equivalence result.

The four unobserved sites (`0x23cff7d`, `0x23d0000`, `0x23d2118` and
`0x23d219b`) are inside the vacant arm of the second user lookup.
The unmodified traces record `owner_entries` pairs of call address and
returned entry tag. The observer requires the book's user map pointer
and the requested 20-byte key at each call, checks the returned tag
against the live map and verifies the resulting order state pointer
after the first default insertion. First visits were occupied in 130/136
perpetual and 127/133 spot calls. All 64 second visits per market found
that key occupied. The test never removes an owner between those calls.
This accounts for the observed gap without proving global unreachability.

## Reproduction

Run at the repository root on Linux x86-64 with Rust 1.95.0 (LLVM 22.1.2),
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33. [offline.log](offline.log)
records the actual commands and results with the local prefix removed.
Use an isolated build directory. All inputs are local.

```sh
p=research/work-items/RE-006-i3915-unlinks
export WORK="$PWD/work/unlinks"
export CARGO_TARGET_DIR="$WORK/target"
mkdir -p "$WORK"
rustfmt +1.95.0 --check --edition 2024 --config skip_children=true "$p"/{lib,peer,differential,display}.rs
python3 -B "$p/target.py" --controls
python3 -B "$p/compare.py" --check-registered
cargo +1.95.0 test --locked --offline --manifest-path "$p/Cargo.toml" --lib
cargo +1.95.0 test --locked --offline --manifest-path "$p/Cargo.toml" --lib --release
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Both Python scripts check the saved output by default. Their optional
`--capture` flag rewrites packet results. The comparator also reproduces the
[registration shard](../../byte-windows/ob-unlinks.json) and
[peer candidates](replacements.json). Omit `--check-registered` to verify
the new build without reading the earlier book-links packet or its shard.

## Remaining scope

Accounting and release are checked at their call boundaries in Rust.
The target-side traces also retain spot balances. Rust uses a projected
market record for the chosen test instruments and a callback observer.
Complete exchange metadata selection, account mutation, arbitrary time
windows, deep owner trees, all panic branches and all possible
order variants remain open. Malformed internal fixtures test partial
mutation and imply no public reachability. No full orderbook, executable
or whole-node identity is claimed.

The second user entry at `0x23cfedf` or `0x23d207a` inlines a vacant
default insertion path. The selected Rust calls the same out-of-line
`or_default` helper at both sites. An explicit occupied/vacant match
recovered this branch but also inlined additional allocation paths.
The two finalizers then grew to 9,170 and 9,163 bytes. That experiment
was excluded. The native unconditional error cleanup at `0x23cf2dc`
and second house lookup at `0x23d0274` also remain unresolved in Rust.

## Integration replay

On 2c16f764a3313e8c757e9f07cf1cbe60968f4671 the rebuilt
`comparison.json` and `bindings.json` differ from the recorded logs
only in the input digest of `tools/x86_115.py`. The interpreter gained
rotate-flag handling in 4495b99789. Both comparisons now record its new
digest. The compiled and placed bytes, call targets, native probes and
relocations agree with the earlier runs. The earlier log digests are
retained for comparison.
