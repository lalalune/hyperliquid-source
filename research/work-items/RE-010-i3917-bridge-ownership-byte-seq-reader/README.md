# RE-010 #3917: complete byte-sequence event-record helper

- Component: bridge event/request decode ownership, worker 31 round 8.
- Target: Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `7f8e5f20f`; previous worker packet: commit `20016607b` (preserved,
  not integrated into this base). No previous packet is needed for replay.
- Result: new complete helper reconstruction and static behavioral closure;
  **complete source/target extents differ; no byte-identity or gate credit**.

## Selection and scope

The lowest-address enclosing reader in the previous worker packet is
`0x1b18ec0..0x1b1aa3d`. Latest-main registry checks show its invalid-length
helper already compared. Its direct call at `0x1b19c5e` instead reaches
`0x1802900..0x1802cb1`, absent from registered windows. The residual ledger and
`RE-001-node115-decoder-type-names/functions.tsv` list that address, but do not
reconstruct it. All-branch #3917 history and the earlier worker packets were
checked; this helper is distinct from their event wrappers, descriptors and
error tables. `research/catalogue/seed-candidates.json` has no inferred seeds.

This packet supplies an independent derived Rust record and complete compiler
helper comparison, plus tests distinguishing byte sequences from ordinary
MessagePack arrays. It does not reconstruct the whole hash parser, whole record
reader, BridgeRequest payloads, or a general replacement for `src/bridge`.
The source Hash32 visitor implements only the byte-array control needed here;
its other formats are expressly outside this packet. No shared files change.

## Observations and inference

All addresses are original ELF VAs, ends exclusive. Replay authenticates the
artifact, parses real `.eh_frame` FDEs, decodes complete selected bodies and
checks all their direct jump destinations against instruction boundaries.
`original.tsv` retains original instruction bytes without trailing spaces;
`observations.json` records FDEs, complete body hashes, CFG edges, source
relocations and the complete-extent comparison. No code is transplanted.

The caller initializes the iterator's count to zero at `0x1b19c4f`, then passes
its stack state to the helper. The licensed rmp-serde 1.3.0 `any_inner` Bin8,
Bin16 and Bin32 path (`src/node-runtime/vendor/rmp-serde-1.3.0/src/decode.rs`)
explains this `SeqDeserializer(buf.iter().copied())` specialization. This is
source attribution, supplemented by the direct target call; the packet does
not newly compare the enclosing 7,037-byte reader.

The helper reads two bytes into integer fields. Empty, one-byte and two-byte
inputs select invalid-length arguments 0, 1 and 2. With a third byte it calls
`0x291f2e0..0x291f352`. That complete 114-byte callee zero-extends the byte,
constructs an unsigned unexpected value, and unconditionally calls
`0x18be120..0x18be1ba`. The latter's sole normal return writes tag **6**.
The caller tests for success tag **9**, so every third-byte value takes the
error copy and writes outer event sentinel **6** at output offset `0x38`.
The branch toward `0x1802a82` cannot be taken after a normal callee return.
Consequently the fourth-element and hash logic in the complete helper is
unreachable for this fresh byte-iterator call, even though present in its CFG.

The expectation vtable at `0x643ddf8` has an actual symbol-zero RELATIVE
relocation at `0x643de10` to `0x292c850..0x292c869`. Its formatter references
all 14 bytes of `enum EventType` at `0x7d0852`. This rules out interpreting
third-byte values 0..5 as accepted bridge event ordinals on this path.
The generic rejection and custom-string helpers already have source comparisons
on main; this packet gives them no new coverage credit.

These are normal-return claims for a valid fresh iterator, valid memory and
successful error allocation/formatting. Overflow panic paths remain present;
the caller starts the counter at zero, and ordinary Rust slice bounds keep
these few increments below the counter limit. Allocator failure, unwinding,
indirect formatting implementations and arbitrary forged internal states are
not behaviorally executed or fully closed here. No target instruction executes.

## Rust and comparisons

`probe.rs` is MIT, independently authored against the established five-field
schema. Serde 1.0.229 derive and rmp-serde 1.3.0 are licensed repository vendors;
`Cargo.lock` pins dependencies. The source retains the actual compiler-emitted
`EthEventId` byte-sequence `visit_seq` body as a complete STT_FUNC section.
Two fresh offline builds must produce identical bytes and relocation records.
The target FDE is **945 bytes**, versus **668 source bytes**; complete hashes are
recorded in `observations.json`. The mismatch is retained rather than padded,
truncated, normalized away or called equivalent machine code. No normalization
masks are used; the common-prefix equality count is diagnostic only, not a
coverage numerator. Source relocation targets are retained, not resolved into
a claim of whole-program linkage identity.

Three source tests check 3,082 cases: nine short-bin boundaries, all 256 third
bytes across three bin-length encodings and four suffix lengths (3,072 cases),
and a positive ordinary-array control with a named Deposit and 32-byte hash.
This tests the externally reachable distinction; it does not execute captured
node code. Structural negative controls mutate each selected instruction after
artifact authentication and require the corresponding contract to fail.

## Reproduce

From repository root, with no arguments and no tracked-file writes:

```sh
python3 -B research/work-items/RE-010-i3917-bridge-ownership-byte-seq-reader/replay.py
```

Requires Python 3, Capstone, pyelftools, Rust 1.95.0 and existing licensed
repository vendors. Cargo is locked/offline, release opt-level 3, overflow
checks enabled, ThinLTO, 16 codegen units, save-temps, path remapping and two
build jobs. Fresh scratch builds and logs go under ignored
`work/worker31-round8/replay-*`. `--record` is only an explicit authoring mode.
The comparator derives repository paths from its own location; it does not
require the old packet, this checkout's absolute path, or prebuilt objects.

## Failures and remaining work

The first source probe wrongly assumed numeric enum tags would succeed. Both
initial tests failed with `invalid type: integer ... expected enum Event`.
Static inspection of the complete byte visitor and its expectation formatter
resolved this: all bytes are rejected, and the diagnostic type name is
EventType. Serde rename alone did not change its generated expectation; a second run passed two tests but failed the diagnostic-name assertion. Renaming the actual Rust enum to EventType resolved that source attribution error. Corrected tests preserve this observation. The initial source had
no valid hash path and emitted 598 bytes; adding the ordinary-array positive
control's byte hash visitor changed the extent. Neither build was credited as
matching the target.

Initial fetch was slow; a concurrent bounded retry exited 124. The original
fetch subsequently completed and created the required clean round-8 branch;
work began against that fetched revision. Baseline `make -j2 doctor verify`
passed. Final checks and exact results are in `verification.txt`; full suite
and catalogue registration remain coordinator-owned.

Next: recover the code-generation context responsible for the full-helper
extent mismatch, then compare its external call/data operands and inactive
success branches without borrowing target bytes. Full bridge identity and
outer request ownership remain unresolved. No gate changes requested.

## Workspace observation

After branch creation and initial selection, another process changed the branch
to `codex/next-nine-31` and created an unrelated `bridge-ownership-vote-pair`
packet. This work did not switch it back or edit/stage that packet. Only files
in this byte-seq-reader directory are authored by this increment.

## Fresh checkout replay

A new source root changed four identifiers in the 15 compiler relocation
records. The complete 668-byte unlinked section still has SHA-256
`d0b1e05a0d103d797ea7401e9a5372f33d9979b5f7d37cf11832add1670b230a`.
The [two-root receipt](replay-roots.json) preserves each fresh spelling
and link address alongside the original checks. The historical linked ELF
was not retained. Its full symbol table cannot be authenticated retroactively.

The archive checks in [bindings.py](bindings.py) pin both original files
before replay. All offsets, kinds and addends must match. Only the Rust
hash suffixes at offsets 237, 307 and 501 and the generated anonymous
Location identifier at 634 may vary. In each of two fresh builds the
link check requires the exact symbol selected by that build's object
and pins the three unlinked callee bodies. The deserializers have real
siblings sharing the same stem. Sending the Hash32 call to one of them
must fail. The Location points to the remapped serde_core
`de/value.rs:1096:17`. The remaining data references resolve to the
five-field expectation and its formatter vtable. The overflow call
resolves through the GOT.

Each live link must reject fifteen changed displacements, four
plausible but incorrect symbol spellings and one wrong sibling.
The original static contracts and all 3,082 source cases still run.
Neither field validation nor the link-only checks introduce a
source-to-target mask. The full comparison stays at 668 versus
945 bytes with zero identity credit.

Both ordinary and `--record` runs now preserve the tracked files.
Each writes fresh observations, disassembly and two copies of the
raw object section and symbol proof to its own ignored
`work/worker31-round8/replay-*` directory.
