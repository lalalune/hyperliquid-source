# RE-012 #3911: unmatched write-observer insertion helper

Component: transport call closure; shared observation/sorting dependency, not
first-party transport byte credit. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit and precise selected comparison records: `inputs.json`.
All new source is independently authored MIT. No registry, gate, production
source, existing packet, or shared file changes.

## New result and overlap

Complete FDE **0x14c71f0..0x14c72c7**, 215 bytes, had no registered comparison
in this snapshot. Static call edges from the assigned write poll are:
`0x5ab2e60 -> 0x5ab5be0 -> 0x47855c0 -> 0x1547530 -> 0x14c71f0`.
Replay decodes each whole caller FDE and checks the direct call or actual
R_X86_64_RELATIVE GOT binding. Exact sites, bytes and FDE bounds are retained
in `observations.json`. This is a transitive timing-observer helper; its
reachability does not mean it is exclusive to transport. Existing RE-008
observer work describes the parent, counters, and line writers. The prior
transport connect rebuild and diagnostic leaves are not repeated here.
The new target was selected after checking the registry and its shards;
all statically resolved callees within two levels of the assigned polls
already had comparisons. No source file pinned by another packet is modified.

## Observations and independent implementation

The target checks `prefix.wrapping_sub(1) < len`; failure reaches `ud2`.
`prefix == len` immediately returns. Otherwise, it extends the prefix by
shifting preceding 8-byte elements right until the current element's ordered
key is no smaller. The key for word `b` is `!b` when its high bit is set,
otherwise `b | 0x8000000000000000`. Equality skips insertion, and the inner
loop stops on equality. The initial pair comparison uses SIMD; the inner
comparison is scalar. The 16-byte SIMD operand at VA `0x4559c0` is retained
and checked. There are no calls, table dispatches, or external helper contracts
inside this function. Branches, padding, return, and invalid-prefix trap all
belong to the complete FDE. The loop assumes readable/writable contiguous
storage; valid length/pointer arithmetic and an already sorted prefix are
caller obligations.

Interpretation: insertion sorting of IEEE-754 binary64 encodings under a total
bit ordering, including signed zeros and NaN payloads. The operation treats
words as bits and performs no floating arithmetic. Original Rust type names,
crate boundary and all caller invariants remain inferred or unresolved.

`recovery.rs` independently expresses insertion using raw u64 elements and
that observed key. Rust 1.95.0, `--crate-type=lib --emit=obj -C opt-level=3
-C panic=abort`, emits **166 bytes versus 215 target bytes**. Two fresh
compilations produce identical complete objects. Source `.text.recover` has
no relocations. Target has one resolved RIP-relative 16-byte constant; source
uses scalar immediates. No normalization, truncation, padding, transplantation,
or relocation masking is applied. **0/1 complete bodies raw-equal**; this is
an extent mismatch and a bounded behavioral recovery, not native identity.

The candidate has a valid-prefix unsafe precondition. It uses
`unreachable_unchecked` outside that domain, whereas the target traps. That
invalid-input ABI difference is deliberately retained, not counted as a match.
An attempted stable `_ud2` intrinsic failed to compile (E0425); it was removed.
No inline assembly or target-byte patch was substituted. The complete poll
mismatches, linked placement and whole-node identity remain open.

## Replay and controls

Run at repository root with installed rustc 1.95.0, Python, Capstone and
pyelftools. No Cargo packages, network, historical Git objects or machine-specific
paths are needed. Only the target artifact and this packet are required.

```sh
python3 -B research/work-items/RE-012-i3911-transport-rebuild-observer-insertion/replay.py
(cd research/work-items/RE-012-i3911-transport-rebuild-observer-insertion && sha256sum -c MANIFEST.sha256)
git diff --check
```

No target or generated executable runs. The replay statically evaluates every
executed instruction of both decoded bodies with synthetic slice and stack
memory, bounds-checked loads/stores, explicit SIMD lane semantics and branch
flags. Unsupported instructions fail. A separate Python stable-sort oracle
checks **2,714 cases**: every length 1–3 tuple from ten boundary words, and
seeded random arrays of lengths 4–24, at start, middle and full-prefix positions.
Boundary words include both zeros, subnormals, maximum finite positive,
infinities and positive/negative NaN encodings. Six invalid-prefix cases
verify the target trap only. This bounded evaluator is not native differential
execution, exhaustive proof, or a general x86 emulator. It does not model faults,
unwinding, aliasing, concurrent access or all invalid pointers.

Three semantic corruption controls bypass body hashes: zero the target SIMD
sign mask, and corrupt the scalar sign immediate independently in each body.
The evaluators disagree with the oracle for each mutation. Another **385**
integrity controls cover a bit flip at each body position plus truncation and
extension of each body. These last controls test digest sensitivity, not
behavioral equivalence. Full artifact authentication precedes all analysis.
Original compact bodies, disassembly, constant, build flags and comparisons
are retained in `observations.json`. `--record` explicitly regenerates it;
default replay compares against it exactly. Build scratch is under ignored work/.

## Verification and gaps

See `verification.txt` for exact results, including replay from an isolated
second absolute path containing only this packet and the target. `make doctor`
passed; `make verify` failed before edits because a pre-existing packet pins a
stale digest of `src/node115-base/src/l1_map.rs`. The failure was neither repaired
nor bypassed. `make reproduce` passed. Full suite/catalogue remain coordinator
work; no claim that they passed here.

Next: establish why the target vectorizes the initial pair and retains the
trap under its original compilation profile. This packet does not recover
observer parent behavior, filesystem effects, complete connect/write polls,
or runtime peer compatibility. No gate or coverage increase is requested.
