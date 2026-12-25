# RE-008 · #3926 · Returning or releasing the vote ancestor set

Worker B, consensus, Linux x86-64 node #115 only. MIT. Original checkout
`08e782023b18634e8586235b0457bd5b641c9e5c`. The capture is
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**When the vote path has accumulated a tree of transaction hashes, which
exits transfer it, which free it, and which first force the lazy cell?**
[walk.rs](walk.rs) reconstructs the entire 1,519-byte callee at
`0x2e20b00..0x2e210ef`. The candidate is **1,517 bytes and unmatched**.
The target and placed Rust agree on 181,950 conditional decisions across
332 fixtures. Native Rust also agrees on the result and the ordered
allocation, initialization and release events for each fixture.

## Reproduce

From repository root with local rustc 1.95.0, Python 3.14.10, pyelftools
0.33 and Capstone 5.0.7 on Linux x86-64, run

```sh
set -eu
p=research/work-items/RE-008-node115-i3926-step2-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --compare
python3 -O -B "$p/verify.py" --compare
```

[verify.py](verify.py) selects a single CPU and runs one compiler at a time.
Set RUSTC to an absolute compiler path for a nonstandard installation.
Scratch stays in `work/i3926-step2-b/`. No Cargo resolution. Only synthetic
Rust fixtures execute natively. The two instruction streams are interpreted
separately with the repository's offline x86 reader. No captured execution,
network, chain, keys or signing. Repository checks belong to the coordinator.

The verifier takes digest-pinned Rust inputs from the checkout or reads the
same files at the original base if they change. It has no registry or HEAD
dependency. It uses the [block layout](../RE-008-i3926-block-unwind/probe.rs)
through Block, renames the unused 72-byte field type, and uses the jemalloc
ABI module from the [snapshot probe](../RE-008-i3928-staking-snapshot-step-115/probe.rs).
Only the scratch copy of [L1Map](../../../src/node115-base/src/l1_map.rs)
adds an inline hint to get for the object comparison. No shared source
change is needed. The standalone fixture build substitutes a logging System
allocator and a logging initializer. The object uses a LazyLock with an
empty String initializer as a layout witness. The real initializer is open.

## Evidence

Change types: non-ui

Test results: [validation.log](validation.log) records normal and optimized
Python replays, tool versions, source inputs and the overlap audit. Two
serial ThinLTO builds in each replay gave 14 identical objects. All retained
outputs agreed on replay. The four-unit control gives a 1,005-byte walk.
With the same source and 16 units, the discrepancy in extent drops from
514 to 2 bytes. These are experimental compiler settings.

Proof of change: [records.json](records.json) includes complete target,
unlinked and placed text, all RELA operands, function symbols, individual
object hashes, FDEs, sampled caller instructions, dynamic slots, the
four-unit negative and corruption controls. [walk.hex](walk.hex) is the
unaltered rustc function. [candidate.json](candidate.json) proposes only
an extent-mismatch row. Neither helpers nor the enclosing vote gain bytes.

Runtime logs: [cases.jsonl](cases.jsonl) stores the native and interpreted
results plus step counts, branch counts and trace digests. The two
interpreters' branch decisions, helper entries, comparison operands, copy
sizes, result and events must agree. The native check compares the tag,
ordered keys and events. It checks all 31 zero prefix bytes before logging
the distinguishing byte. No wall clock or user data enter these checks.

### Why this edge

The [previous trace](../RE-008-node115-consensus-multistep-trace/) included
the walk and insertion, with a set-drop stub. The
[earlier proposal work](../RE-008-node115-hotstuff-vote-and-qc/timeout-proposal-ancestry/)
checked round equality. The voting model stores a Vec and a visited set.
This packet follows the compiled set into its destructor, including after
a second tree split level, and checks the complete emitted walk against
the capture. The earlier i3926-a/b and pair-a/b packets cover broadcaster
membership, permit handoff, quorum and the adjacent pruning/admission
frames. Worker A's step covers settings release.

At `81c2cd1ca70fb5a73e6bc1c83bfb6599384b1445`, scanning the root registry
and all shards (1,125 files total) plus the catalogue for interval overlap
found no vote or walk window. All three helpers are registered dependencies.
A second scan at `2cc1c88305376be1866d2e250582178a9de8736b` checked
1,132 registry files and the catalogue with the same result. Both checks
used start < queried end and queried start < end on windows and extent
mismatches. The intervening inventory refresh still labels the vote
emulated-entry and the walk library-instance.
Seed candidates are empty. The [ownership inventory](../RE-008-node115-consensus-owned-inventory/candidates.tsv)
classifies the walk as library-instance. The three callers, certificate
selection and round policy support a consensus allocation for review.
This inference leaves the inventory unchanged.

All addresses are original half-open ELF VAs. The verifier reads the
header index, checks each FDE's PC and length, and decodes each complete
caller range. The walk's FDE is at `0x11b24f4`. Incoming E8 instructions
are at `0x2e0808b` in the 3,397-byte vote `0x2e07a00..0x2e08745`,
`0x2e1439e` in `0x2e13ea0` and `0x2e1e156` in `0x2e1da10`.
The vote passes state+0xb8 in RSI and tests the returned tag at rsp+0x80.
Tag 1 goes to the exit at `0x2e08058`. Tag 0 passes the set into the
second batch loop. The caller itself has no compiler comparison here.

### Observed path and interpretation

* The current key comes from certificate+0x48. The pending map at
  Store+0x208 uses a wrapped 408-byte ring row or a B-tree with 376-byte
  values. The direct ring call at `0x2e20d1a` reaches `0x24c5ba0`.
* The tag at block+0x18 selects round +0x50 or +0xa0. Increment saturates.
  The unsigned test at `0x2e20d97` stops accumulation at or below
  Store+0x2c8. Equality returns the set without the boundary block's
  transactions. Below returns the current hash. Zero uses Store+0x2d0
  and requires equality even when that word is larger.
* Above the bound, duplicate keys skip insertion at `0x2e20ec9`.
  The first leaf uses 368 bytes. The E8 at `0x2e20fb1` reaches
  `0x1c89780` for subsequent distinct keys. After traversal of the
  transactions the simple link is at block+0x20. For a timeout the
  extra certificate at +0xa8 wins if present, otherwise +0x18 supplies
  the link. The timeout round still controls the threshold.
* A nonzero lookup miss reaches `0x2e21030`. A nonzero Once word at
  `0x64f01d8` selects the slow call at `0x2e210c3`. A skipped round
  bypasses it. Both failures store the current hash at output+1 and
  call `0x246fa80` at `0x2e2105f`. The separate unwind call at
  `0x2e210dc` was checked statically.

For example, with 11 descending hashes on block 12 and keys 1 through
12 on block 7, the twelfth distinct key splits the first leaf. All three
paths allocate 368, 368 and 464 bytes. A cold miss at key 14 records
Once, then frees 368, 368 and 464. A warm miss returns the same hash
and frees without Once. A lower round at key 2 returns 2 and also skips
Once. An equal round transfers all 12 keys with zero frees during the walk.

### Comparison and controls

| Whole function | Raw bytes equal | Placed bytes equal | RELA fields |
|---|---:|---:|---:|
| 0x2e20b00 walk | unequal extents | unequal extents | 16 |
| 0x24c5ba0 ring search | 457/477 | 477/477 | 5 |
| 0x1c89780 recursive insertion | 2,339/2,499 | 2,499/2,499 | 40 |
| 0x246fa80 set release | 811/849 | 835/849 | 6 |

Zero raw-equal, two relocation-qualified, two unmatched. Each four-byte
field uses S + A − P for a direct destination, GOT slot or data base.
Addends are −4 except +20 for the Once state at static+24. These are
conditional placements at observed addresses. There are no placed masks.
No prefix or aligned score is assigned to the unequal walk. All 16
references have the same destination sequence. The five ring relocations
bind to the memcmp import at `0x64dfb50`. This checks the endpoint
previously left open in the twin label. The set release emitted here differs
at two pairs of independent moves, starting at `0x246fac3` and
`0x246fc74`. The captured order copies RBX to RDI before clearing EAX.
The compiler reverses them. Neither body branches into a pair's interior.
The already registered release comes from a different build.

The 52 entries in `transfers` pair calls, jumps, returns and UD2 by order.
The last two entries of each jump row index the next transfers reached
on its taken and fallthrough paths. Instruction addresses and scheduling
still differ. [oracle.py](oracle.py) compares the dynamic sequence by
transfer index and direction. [cases.rs](cases.rs) independently builds
the corresponding Rust inputs.

Each case gives storage (0 ring, 1 tree), link (0 simple, 1 timeout high,
2 timeout extra), first block count (0, 10, 11, 12, 96) and exit (0 equal,
1 missing, 2 below, 3 zero equal, 4 zero above, 5 maximal equality,
6 warm miss, 7 zero below, 8 initial zero, 9 initial miss, 10 maximal
round above the bound). Storage 2 and 3 add an empty tree and a leaf gap.
Of 332 cases, 120 succeed and 212 reject. All 26 walk conditionals are
reached and 24 take both outcomes. Two separate interpreter probes supply
Ok(len) at the ring boundary and null at the first allocation. They check
rejection at `0x2e20d2f` and the error call with alignment 8 and size 368
after `0x2e20de1`. These forced inputs have no native reachability claim.

Four instruction mutations and four independent Rust changes alter the
round cutoff or saturation, extra link, cold miss or equality test. Each
changes a logged outcome. All 2,976 single-position low-bit flips in the
two matching placed helpers break equality.

## Limits

This is a bounded finite-chain reconstruction. It assumes read-only maps
and normal helper returns. The interpreter models allocation, deallocation,
memcmp, memcpy, memmove and Once. It skips actual initialization and
does not model a runtime allocator or exception propagation. Panic data,
the Once vtable, dynamic linker, unwinding and original build remain open.
No new matched window, shared registry edit, progress gate or whole-node
claim. Next isolate the load of block+0x18 across the empty transaction
branch. The target reuses it at `0x2e20fdd` while the candidate rejoins
the tag load after the loop.
