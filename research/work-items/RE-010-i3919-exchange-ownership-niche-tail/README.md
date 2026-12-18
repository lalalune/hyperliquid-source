# RE-010 #3919: niche-selected payload and trailing-allocation ownership

Component: exchange trading / modify-order call graph; shared destruction helper.
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base: `6a8cade8329cfeee942977cb645d27412e6b0e90`.
Coordinator snapshot consulted: `b659f4b9efc79b7f76fd80ae79360d08b696bdea` (`refs/remotes/coordinator/w10`).
Claim: new static ownership proof and independently authored MIT Rust projection;
**not binary identity or target-execution equivalence**. No gate changes.

## Question and overlap

Which payload and allocation does `0x5b20e00..0x5b20ec8` own, including when
its nested destructor unwinds? The previous filter/unwind packet covers other
functions. The untracked event-slice packet leads to `0x5b0cb20` but leaves its
variant-dependent destruction unresolved; it is preserved without edits or
commit inclusion. This packet independently reads all needed target evidence.
The new helper has no window in the root/sharded comparison registries of the
coordinator snapshot and no README/Rust address match there. Candidate
`0x5b118c0` was excluded because it already has an exact-copy registration;
`0x5242f10` already has a dependency comparison. No whole-function ownership
claim for their parent `0x5b0cb20` is made.

The exchange catalogue assigns trading orchestration and orderbook/risk/assets/
fees dependencies; the seed-candidates inventory contains no items. Neither
supplies function boundaries. Actual FDEs, instructions, jump-table entries,
ELF relocations and LSDA supply this packet's evidence. No inventory or literal
analysis changes; `make reproduce` is not applicable.

## Original binary observations

All addresses are original ELF virtual addresses; replay maps section headers
and authenticates the entire artifact before reading. Full decode covers the
200-byte helper, including cleanup. Compact windows prove the selected chain:

`0x555d440` caller, call `0x555e05a` → slice drop `0x5b4b300` →
element drop `0x5b0cb20` → outer tag 3, payload +8 → `0x5b20e00`.

The parent subtracts 2 from its tag, uses unsigned selection, and indexes the
signed-relative table at `0x93d328`. Entry 1 leads to `0x5b0cc70`, which adds 8
to the payload pointer and tail-jumps at `0x5b0cc85` to this helper. The captured
outer table has eight entries. This establishes this edge, not every possible
caller or a concrete high-level element/event type.

Let `N = 0x8000000000000000`, and `p` be this helper's argument. Its initial
word is classified by XOR with N and a signed conditional move:

| Initial word | Prefix destructor argument | Capacity / allocation pointer |
|---|---|---|
| N | p+8 | p+0xb0 / p+0xb8 |
| Any nonnegative i64 word, or N+1 | p | p+0xa8 / p+0xb0 |
| Other negative words | No call; return | Not read |

The prefix call is `0x5b1e430..0x5b1e559` (297-byte FDE, opaque here). Capacity
is read **after** this call. On normal return, N and zero skip release; other
words pass pointer, `capacity << 5`, and flags zero to slot `0x64df4a0`.
That slot has R_X86_64_RELATIVE addend `0x635de30`, the allocator target named
by existing allocator evidence. This packet proves the slot/arguments, not
its internals. The normal release is a tail jump.

The cleanup-only LSDA at `0x3f34c4` is 18 bytes including its header. Its exact
(start, length, landing, action) rows relative to this helper are:

- `(0x31, 8, 0x9c, 0)`: prefix at p; cleanup reads p+0xa8 / p+0xb0.
- `(0x50, 5, 0x8b, 0)`: prefix at p+8; cleanup reads p+0xb0 / p+0xb8.
- `(0x55, 0x73, 0, 0)`: no local cleanup destination.

Both cleanup paths release only when capacity is **signed positive**, then
resume the saved exception through `0x63f0a50`; replay resolves its PLT import
as `_Unwind_Resume`. Thus the two paths agree for valid capacities (zero,
N, or positive capacity whose byte extent fits isize), but not for arbitrary
negative corrupted words. That distinction is retained, not silently replaced
by a single predicate. No arbitrary-corruption safety claim is made.

## Independent Rust and actual comparison

`helper.rs` implements the complete selection/release operation with a Rust
cleanup guard; the prefix destructor and allocator remain explicit external
boundaries. It reads the same fields after the prefix call, retains the two
normal/unwind predicates, and emits cleanup without copying target machine
code. The compiler's separate unused Cleanup::drop body earns no credit.
No Cargo manifest or dependencies are required for this one-file probe.

Two builds at different temporary source paths with rustc 1.95.0,
`--crate-name niche_tail --crate-type lib --emit=obj -C opt-level=3
-C panic=unwind`, produce identical function bytes, relocations and LSDA.
The complete selected source function is **165 bytes**, target **200 bytes**:
**extent mismatch**, zero matching full bodies, no normalization masks.
The source merges the two payload branches and has different register/call
forms. Both complete bodies, source relocations and exception table bytes
are retained in observations; no padding, truncation, linking against target
bytes, registration or identity credit is used. A prefix byte-equality count
is diagnostic only, not an aligned-window coverage numerator.

## Replay and controls

From repository root, offline with the pinned Rust toolchain, Capstone 5.0.7
and pyelftools installed:

```sh
python3 -B research/work-items/RE-010-i3919-exchange-ownership-niche-tail/replay.py
```

No arguments are required. Normal replay writes only temporary ignored work/
files and removes them. `--write` explicitly regenerates observations.
The replay never executes or emulates captured target instructions. Only the
independent Rust probe executes, with a recording prefix/allocator substitute.
The oracle is a manually recovered abstraction of the checked instructions,
not an observed native runtime trace; its translation remains a review boundary.

512 fixture traces cover eight tag classes, eight capacities, normal/panic
prefix exits, and four post-call capacity conditions (unchanged, 0, 7, N).
They check call ordering, shifted/unshifted argument, size, zero flags, exactly
one/no release, propagated exception and unchanged descriptor outside the
mock's permitted update. Inputs include zero, maximum valid byte extent,
sentinel and synthetic negative corruption words. Mock pointers are never
freed or dereferenced by an allocator. The prefix may change the trailing
capacity in tests to discriminate reading before versus after the call; this
does not assert that the actual prefix does so.

49 controls reject changed instruction anchors/indirect-call opcodes or LSDA
landing rows, bypassing artifact/snapshot hash checks. Twelve half-open LSDA
boundary checks include adjacent start/end positions. These are static
consistency controls, not exhaustive semantic corruption testing. Four fresh
source mutants are rejected: wrong element size, wrong payload offset,
zero-capacity cleanup release, and releasing the absent tail. The wrong-offset
mutant exits 101 on the descriptor invariant; the other three complete and
produce differing traces. The initial replay treated that expected 101 as an
unexpected failure; the final harness records it explicitly as an invariant
rejection. This failure was not hidden or accepted as a successful probe. The first
no-argument replay also exposed a tuple/list mismatch when comparing the
in-memory LSDA boundary report to its saved JSON; converting those report
rows to lists fixed serialization consistency without changing saved target
evidence. Subsequent no-argument replays passed.

`observations.json` retains original target bytes, full FDEs for the chain,
compact xrefs/jump table, LSDA, source comparison, fixture digests and control
results. `offline.log` is the successful no-argument output.

## Validation and remaining gaps

`make -j2 doctor verify` passed before changes (10,448 manifests / 75,509
entries); verbose output is `work/worker19-doctor-verify.log`. Exact rebuild
readiness remains false. Final `make -j2 doctor verify` also passed; its log is
`work/worker19-niche-final-doctor-verify.log`. No-argument replay passed from
both repository root and work/. All five manifest entries and
`git diff --check` passed before staging. Full suite/catalogue checks
belong to the coordinator and are not claimed here.

No integrated exchange implementation, high-level Rust enum identity, complete
parent variant destructor, allocator/unwinder closure, or full exchange identity
is established. The 165/200 extent mismatch is outstanding. Next bounded
question: recover the opaque 297-byte `0x5b1e430` prefix destructor and its
field ownership, then connect it to these two payload layouts. All prior
packets and shared registries are unchanged.
