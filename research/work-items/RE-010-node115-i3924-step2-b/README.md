# RE-010 · #3924 · Pending transaction checks before action 8 submits

**One new unequal-extent candidate at 0x4210fa0.** All three `evm_raw_tx`
handlers use this guard. An active duplicate wins over a fee error in the
same row. Across rows, the first rejection wins. A replacement with a zero
priority fee on either side skips the priority fee threshold.

Only Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Original source and reference base `08e782023b18634e8586235b0457bd5b641c9e5c`.
Independent MIT Rust. Work item `RE-010-node115-i3924-step2-b` for
lalalune/hyperliquid-source. All addresses are ELF VAs before load bias,
ends exclusive. Text file offsets here are VA minus 0x1000.

## Evidence

**Change types** — non-UI, standalone Rust reconstruction and static comparison.

**Test results** — [offline log](offline.log) and [per-case results](paths.tsv).
Two independent serial builds agree on the full local object. Rust agrees
with 614 cases per caller, 1,842 comparisons. The separately placed compiler
body agrees for 614 central paths. All 15 operand corruptions, three wrong
extents and six status mutations were detected. The coordinator owns the
shared checkout checks.

**Proof of change** — [records](records.json) retain the caller spans, FDE
records, unplaced and placed compiler output, original guard, relocation
bindings, switch cells, controls and source hashes. [Instructions](instructions.tsv)
decode the full target and placed candidate separately. The guard's absolute
size difference falls from 38 bytes to one by deferring the incoming fee
load until after the old fee's checked product and division. Neither body
matches. [candidate.json](candidate.json) proposes one `extent-mismatch` row
for review, with [guard.hex](guard.hex) containing only the unplaced compiler
section. No registration, gate change or byte credit.

**Runtime logs** — [offline.log](offline.log) is an offline replay of
authored Rust and static instruction interpretation. No captured executable
was run. No external action or service is involved.

## Reproduce

From the repository root on Linux x86-64, with the checkout's cached
dependencies, Python 3.14.10, Capstone 5.0.7, pyelftools 0.33, Cargo 1.95.0
and rustc 1.95.0 (59807616e, LLVM 22.1.2).

```sh
p=research/work-items/RE-010-node115-i3924-step2-b
bash "$p/replay.sh"
```

[build.sh](build.sh) uses the existing
[locked support crate](../RE-001-i3917-bridge-retain-predicates/probe/)
and vendored chrono 0.4.38. The offline builds warn about chrono's
`cfg(bench)`. The comparison uses Rust 2024, opt-level 3, overflow checks,
one codegen unit, ThinLTO, saved objects and a no-op linker. The native
[fixture driver](cases.rs) links with the system allocator. Its scratch
copy of the base probe ends before the unresolved jemalloc imports. Both
builds of the guard use the original support package. All temporary files
stay in `work/i3924-step2-b`. No worktree version or live registry check
is required by the main replay.

Moving the checkout changed the Cargo disambiguators on two chrono names
and one anonymous LLVM label. Replay keeps both raw reports. It checks
that each compiler-generated suffix is consistent across the two variants
and that each log agrees with its own report and deferred object digests.
The cross-check ignores those suffixes and whole-object digests only.
Both deferred objects must still agree within each replay. All function
bytes, target data, offsets, bindings and fixture outputs compare exactly.

Optional overlap checks, with the two original commits available locally.

```sh
python3 -B "$p/overlap.py" | cmp - "$p/overlap.log"
python3 -B "$p/overlap.py" --live
```

[Overlap results](overlap.log) include the registry root and every listed
shard at the base and at `81c2cd1ca70fb5a73e6bc1c83bfb6599384b1445`.
No intersection with these four FDEs. The generated progress table initially
listed 691 first-party rows against 697 in the live shards. The seed catalogue
had no inferred candidates. The intervening #3924 wrapper at 0x2c506f0,
earlier paired display-map and router-unwind packets, and the other worker's
display-tree operation are distinct. Live PR status was unavailable offline.

The [action-dispatch inventory](../RE-010-node115-action-dispatch-function-inventory/inventory.tsv)
lists this interval as a private callee of the three router entries. The
[pool inventory](../RE-001-node115-evm-pool-replace/members.tsv) also lists it
as open under EVM. The proposed allocation uses the former rule. Count the
physical interval once across both components. The prior
[lookup](../RE-001-node115-evm-pool-lookup/), [insertion](../RE-001-node115-evm-pool-insert/),
[submit](../RE-001-node115-evm-pool-submit/) and
[product](../RE-010-node115-evm-action-product/) packets cover other functions.
Their layout and field hypotheses inform this probe.

## Observed control flow

| Copy | Wrapper call | Handler | Call to 0x4210fa0 | Later submit site |
|---|---|---|---|---|
| Central | 0x2c1c547 | 0x2a1dd50 | 0x2a1e92c | 0x2a1ea0e |
| Timed | 0x5550057 | 0x4fb8990 | 0x4fb956c | 0x4fb964e |
| Recording | 0x54fa717 | 0x4fb7b60 | 0x4fb873c | 0x4fb881e |

Each handler spans 3,617 bytes. [paths.py](paths.py) starts at +0xb33
after the lookup, with a synthetic row pointer or zero in RAX. Missing
or clear row+28 selects R13+0x2240. Set selects R13+0x25f0. At +0xbdc
the five register arguments point to a result, the selected map, a copy
of exchange+96, a 20-byte address and a transaction. Bytes at stack
+0x2f0 and +0x300 feed the address copy at +0x20 and +0x30 earlier.

FDE 0xe8a288 covers [0x4210fa0,0x42114d1). The map uses a capacity
niche, a compact 48-byte row with vector at +24, or a tree with keys
at +0x110 and child pointers at +0x1f0. Each 352-byte vector element
starts with a 12-byte timestamp and has a 336-byte transaction at +16.

1. The constant at 0x459ac0 is 86,400. The scan proceeds only for a
   timestamp plus that duration strictly greater than the supplied clock.
   The maximum timestamp at 0x4679d0 supplies the fallback. Equality at
   the day boundary skips the record.
2. Calls at 0x42112cc and 0x42112dc select the stored and incoming
   cached identifiers. Equality across 32 bytes immediately returns tag
   3 with word 38 at +16, even for synthetic unequal nonces.
3. The incoming switch at 0x7c7608 and old offsets at 0x7c9820 select
   the same nonce field relative to each transaction. Tag order 0 through
   4 gives offsets 112, 104, 120, 136 and 120. Different nonces continue.
4. The old fee at transaction +64 for tag zero or +80 otherwise must
   multiply by 110 without unsigned 128-bit overflow. The incoming fee
   must reach the product divided by 100, rounded down. For 101, 110
   fails and 111 passes. For two nonzero priority fees, tags 2 through
   4 use the same rule at +96. Either failure returns tag 3 with word 42.
   The first product branches on overflow before division. The second
   checks its saved overflow flag after division.
5. A miss or exhausted scan returns 37. At handler +0xbe9 the failure
   edge leads to the outer word 0x160 at result +16, inner byte 3 at +32
   and word 38 or 42 at +48. Stop at cleanup +0x5df. Continuation copies
   368 bytes and reaches +0xcbe through slot 0x64e7000, bound to 0x434daa0.
   Stop before that call, checking the pool flag, transaction and address.

## Comparison limits

[pending.rs](pending.rs) specializes the repository's
[L1Map](../../../src/node115-base/src/l1_map.rs). The names for tags,
fees, nonce and cached identity are inferred. The probe treats unused
fields as opaque and requires initialized cache cells. The 509-byte
compact search agrees after its five memcmp placements. The 55-byte
Rust cache accessor omits initialization and differs from the 235-byte
selector at 0x3ef3bd0. No transitive credit.

[verify.py](verify.py) uses each object's own field offsets, resolves
S+A-P against observed symbol or GOT addresses, and independently checks
the decoded destinations in the target. The 15 four-byte fields comprise
six GOTPCREL, three PLT32 and six PC32. All have addend −4 except the
two maximum-time references with 0 and +4. Five additional PC32 entries
use the compiler's own local labels. All five jump destinations differ
in VA and all land on instruction boundaries in their respective bodies.
The offset table, day constant and maximum timestamp agree. No masks,
padding, truncation or aligned-byte score. This is observed placement,
with no final link, vtable, exception metadata or whole-program claim.

| Full guard candidate | Length | Raw equal | Placed equal |
|---|---:|---|---|
| Eager fee control | 1,291 | No | No |
| Deferred operand | 1,330 | No | No |
| Target | 1,329 | — | — |

The target has 318 decoded instructions, the deferred body 311. At
0x4210fb1 the target saves R8 at stack +16 and the compiler uses +8.
The target priority tests at 0x4211401 and 0x4211422 consume both tag
words. The compiler uses 64-bit comparisons at 0x42113fa and 0x4211410.
The next source question is which variant accessor keeps the full tag
live across the first division while retaining the correct nonce switch.

The static interpreter follows the actual search, cached selector and
chrono time and date helpers. Hooks model memcmp, memcpy, the fixed
duration conversion and unsigned division by 100. The placed comparison
substitutes the compiler guard and compiler table/constant data in a
separate decoder with those same target helper bindings. It never changes
the ELF. Of 318 target instruction starts, 312 were traversed. Four
padding NOPs and two duration clamps were untouched. The six decoder
mutations change expiry, duplicate, nonce, fee factor, priority factor
and error payload. [records.json](records.json) gives the status pairs.

In [paths.tsv](paths.tsv), inputs start with map mode, pool flag and
maximum-clock flag. Modes 0/1, 2/3 and 4/5 select hit/miss in a wrapped
deque, tree leaf and one-level tree. Flag 2 means a missing row. The
incoming five words give tag, synthetic identifier, nonce, fee and tip.
Each existing item prepends a time selector to those five. Selectors
0/1/2 differ by nanoseconds, 3 advances the date, 4/5 vary seconds,
9 selects maximum. Output zero denotes reaching submit. Each caller
gives 428 continuations, 59 duplicates and 127 fee failures.
`compared_rows` records the zero-based entries reaching cached comparison.
Synthetic combinations isolate branches. Wire validity, earlier checks,
uncached identifiers, arbitrary date ranges, later submission effects,
cleanup and full handler equivalence remain open.
