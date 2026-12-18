# RE-010 #3917: fresh native-layout recursive predicate pair

Component allocation: bridge request ABI/word encoding. Dependency role: ethabi
recursive token classification; no new first-party coverage claim.
Sole target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `b659f4b9e` (`refs/remotes/coordinator/w10`), clean branch
`codex/next-ten-32`. New authored files are MIT. Static target inspection and
execution of authored fixtures only; no captured execution or signing.

## Distinct gap and overlap

The token-normalization packet established the predicate semantics but retained
an unmatched 120-byte semantic-shape candidate against two 158-byte functions.
This increment closes that **fresh compiler body** gap for both complete
predicates and both dispatch tables. It does not repeat or claim discovery of
the earlier tag mapping. No existing source, evidence, registry or gate changes.
The registered bridge paths and current normalization, recursive-size, dynamic
tail and collector packets were inspected. The seed catalogue is empty.

The prior worker commit `8ad5993ffa397187166e558dce6aefa8dd04d91b` remains in
Git history but its head-call-binding packet is absent from the supplied snapshot.
Its README was inspected through Git; that work compares a different function,
`0x169e5a0`. Its raw evidence was neither overwritten nor re-created. This new
packet depends only on files present in the supplied snapshot. Prior evidence
for these predicates remains byte-for-byte unchanged.

## Implementation and actual comparison

`predicate.rs` is an independently authored borrowed descriptor projection:
40-byte aligned records, a tag byte at +0, child pointer at +16 and count at +24.
Both recursive functions are private and `inline(never)`; an exported wrapper
keeps the pair reachable. The wrapper is not included in the comparison.
No inline assembly, byte embedding, target transplantation or dependency source
copying is used. Compilation needs only the installed Rust standard library,
not a new Cargo graph or external dependencies.

Two fresh rustc objects are identical. `results.json` preserves their digest,
compiler version, complete source and placed section bytes, all actual RELA
entries, original FDE records and every decoded control-flow edge.

| Complete section | Target ELF VA | Before placement | After placement |
| --- | --- | ---: | ---: |
| Predicate A | `0x169da90..0x169db2e` | 153/158 | 158/158 |
| Predicate B | `0x169db30..0x169dbce` | 150/158 | 158/158 |
| A jump table | `0x47b6b8..0x47b6d8` | 0/32 | 32/32 |
| B jump table | `0x47b6d8..0x47b6f8` | 0/32 | 32/32 |

Only actual ELF PC32/PLT32 relocation fields are written, using
`S + symbol_value + A - P`. There are two fields per function and eight per
table. Self-recursion is already resolved by the compiler and is unchanged.
No masks, trimming, padding or omitted table entries. Function .text file
offsets are VA minus `0x1000`; table coordinates are translated via ELF sections.
The 316 function bytes and 64 table bytes are separate denominators.

Placement addresses are **target-derived**, not independently recovered with
the compared functions hidden. Table sites come from the earlier authenticated
predicate analysis; call destinations are also checked against disjoint
normalizer xrefs at `0x169dd54 -> 0x169db30` and
`0x169de00 -> 0x169da90`. Its full FDE is
`0x169dcc0..0x169de5b` and its hash is checked on replay. This proves selected
compiler sections after explicit placement, not independent whole-link identity.
The recursive pair calls only each other; its read-only tables are fully
compared. There are no allocator, panic, imported-call or vtable dependencies
inside these two function bodies. Source unwind sections are not compared.

The initial public-function experiment emitted 175-byte bodies with GOT-based
recursive calls. Making the functions private reproduces direct calls and the
158-byte layouts under the same compiler. That experiment is a build-context
observation, not proof of the original source visibility. The previously
retained 120-byte shape implementation is untouched.

## Observations, assumptions and ownership

`observations.asm` is limited to the two original complete FDEs. Existing
semantics are reused only after checking the target digest, FDEs and full-body
hashes. Original jump-table destinations drive the Python expected results;
this is a static control-flow oracle, not target emulation or differential
execution. Both predicates short-circuit recursive child scans. Names A/B,
field roles and token ownership interpretation remain inferred.

The Rust type is a **borrowed view**, not an owning native enum. Unread fields
are opaque test storage, even where names suggest capacity. Safety requires
initialized aligned records and finite trees; recursive child slices must stay
live and satisfy Rust slice bounds. No arbitrary pointer, corrupt native
descriptor, cycle, allocation failure or stack-exhaustion behavior is promised.
Only valid tags 0..9 are exercised. The source fallback for other tags is not a
claim that invalid native enum discriminants are accepted.

The fixture driver owns every child array in a box and keeps all boxes alive
through both calls, including when the arena vector moves. Empty arrays have
valid aligned dangling slice pointers. Layout assertions check size, alignment
and child offsets. Opaque capacity/extra fields use unrelated sentinel values;
all child records are checked unchanged after classification. No native token
construction, destruction or allocator compatibility claim is made.

## Replay and controls

Run from repository root, with no required arguments:

```sh
python3 research/work-items/RE-010-i3917-bridge-rebuild-native-predicate-pair/replay.py
make doctor verify > work/worker32-doctor-verify.log 2>&1
make reproduce > work/worker32-native-predicate-pair/reproduce.log 2>&1
git diff --check
```

Python 3.12.3, Capstone 5.0.7, pyelftools 0.33; rustc 1.95.0
(`59807616e`, LLVM 22.1.2), Linux x86-64. Exact compiler flags are in replay:
edition 2021, opt-level 3, repository path remapping, sequential builds. At most
one compiler process runs. No downloads. Replay verifies MANIFEST.sha256 and
writes only ignored `work/` outputs; `--record` was used for initial snapshots.

- 2,941 cases: every valid tag; empty groups; 0,1,2,3,7,16,33 children;
  every dynamic/static child position; alternating nested groups through depth
  128; and 1,000 deterministic generated trees through depth five.
- Four compiled mutants are rejected by 1,143, 787, 138 and 382 cases:
  missing dynamic tag 8, `all` instead of `any`, skipping the last child, and
  missing tuple tag 9. Mutants retain valid memory accesses.
- 344 comparison rejection controls: every source byte outside relocation
  fields, every one of 20 relocation addends shifted both directions, and
  each complete section truncated. These test comparison sensitivity, not
  execution of malformed target inputs.

## Validation and remaining gaps

`validation.txt` retains compact actual output. No-argument replay and
`make reproduce` pass. `make doctor` succeeds with analysis_ready=true and
exact_rebuild_ready=false. Baseline `make verify` fails at
`verify_packets: Packet file digest mismatch: src/clearinghouse/src/margin_tiers.rs`.
That unrelated existing file and its evidence were not changed or bypassed.
Coordinator owns full-suite/catalogue checks. No acceptance gate is requested.

Remaining gaps: native owning token ABI and lifetime integration, source/target
unwind identity, original compiler visibility/build context, integrated encoder
and bridge identity, independently derived global placement and whole-ELF
identity. Next bounded question: reproduce the larger token normalizer while
preserving the now-matched pair's native descriptor and direct-call context.
