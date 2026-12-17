# RE-010 #3917: recursive bridge ABI word sizes

Component: bridge. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base: `32d4ba6fa2cf17f1b34236bc2c0768b15e0d7b8d`.
New source is independently authored MIT Rust. Static inspection only;
only newly compiled fixture programs execute. No signing, hashing, captured
execution, network requests, registry changes, or gate changes.

## Gap and scope

The existing bridge request encoder implements selected request shapes. The
ABI-layout packet establishes head/tail sizes for their simple descriptors;
it does not implement the complete recursive sizing helpers in an owned bridge
crate. This increment adds `word_layout::WordLayout` to the existing
`src/node115-bridge-request-abi` crate, with both complete size projections,
all five normalized classes, and explicit overflow in every build profile.
The public dependency encoder remains separately attributed; this does not
claim newly discovered first-party code or new matched-byte coverage. The
existing `dep-vendored-crates-01.json` entries
`node115-ovf-vendor-169e650` and `node115-ovf-vendor-169e6d0` already
attribute these helpers to ethabi 18.0.0 and retain dependency comparisons.

Overlap review included latest main, the bridge implementation paths in
`research/components.json`, the generated bridge catalogue row, the empty
seed-candidate catalogue, and `git log --all`. Prior worker commits
`4cb7d906c` (word collector) and `136841a3c` (dynamic-byte append) remain on
older branches and are not repeated or modified. This is a distinct helper
pair; it neither collects words nor emits dynamic payload bytes.

## Observations and inferred names

All addresses below are ELF virtual addresses. Replay authenticates the whole
artifact and actual FDEs; instruction coverage reaches each complete extent.
`observations.asm` retains original instruction bytes without trailing spaces.
`records.json` retains FDE lengths, body hashes, decoded control flow, every
RIP-relative reference in the bounded bodies, and source compiler bytes.

| Native class | Head `0x169e650..0x169e6ca` | Tail `0x169e6d0..0x169e7c0` |
| --- | --- | --- |
| 0 | count at +4 times 32 | zero, ignores count |
| 1 | sum of child heads | zero, ignores children |
| 2 | 32, ignores count | count at +4 times 32 |
| 3 | 32, ignores children | sum of each child head then tail |
| 4 | 32, ignores children | 32 plus each child head then tail |

The tail switch table at `0x47b784` has five signed-relative entries; replay
checks all destinations. Composite descriptors have child pointer at +16,
length at +24, and 32-byte child stride. Empty class 1 has head 0; empty class
3 has tail 0; empty class 4 has tail 32. The head multiplication checks
`count > 0x07ffffff` at `0x169e66f`; tail multiplication checks the same bound
at `0x169e6ee`. Recursive sums are checked u32 additions, not usize arithmetic.
At `0x169e72c/0x169e738` and `0x169e76c/0x169e778`, the accumulator adds the
child head before its tail. Skipped children must not cause an overflow.

`Static`, `StaticGroup`, `Dynamic`, `DynamicGroup`, and `Array` are semantic
names inferred from these operations and the existing normalizer evidence,
not recovered source names. The new safe enum is not a native pointer ABI.
The caller/normalizer FDEs `0x169dcc0..0x169de5b`,
`0x169e1d0..0x169e342`, and `0x169e350..0x169e59b` are authenticated in full.
Direct call pairs at `0x169e205/0x169e232` and
`0x169e3b3/0x169e3c4` connect this helper pair to word serialization and
allocation sizing. The normalization and serializer implementations are not
recovered again here.

## Compiler and dependency comparison

Two fresh rustc 1.95.0 builds produce byte-identical objects. Flags:
`--edition=2021 --crate-type=lib --crate-name bridge_word_sizes --emit=obj
-C opt-level=3 -C overflow-checks=yes -C codegen-units=1`.
The complete head body is **150 source / 122 target bytes**; the complete tail
body is **221 source / 240 target bytes**. Both are extent mismatches: no aligned
percentage, masks, padding, trimming, relocation application, or identity claim.
Raw compiler bodies and all 7 head / 12 tail RELA entries are retained.

Native recursion uses direct calls. Overflow paths call slots
`0x64df520 -> 0x1681da0` and `0x64df870 -> 0x1681dc0`; replay resolves their
ELF dynamic relocations and checks both 25-byte callee FDE hashes. Native
Location addresses and the tail jump table remain separate data dependencies.
Source recursion uses GOT-relative relocations; explicit checked operations
reach `core::option::expect_failed`, with new message/Location data. Those panic
calls and data are **not equivalent native dependencies**. The safe model
preserves overflow detection, but makes no panic-message/unwind identity claim.

## Replay and controls

From repository root, no arguments and no tracked-file writes:

```sh
python3 research/work-items/RE-010-i3917-bridge-rebuild-recursive-word-sizes/replay.py
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/work/worker32-round5/cargo" \
  cargo +1.95.0 test --offline --locked \
  --manifest-path src/node115-bridge-request-abi/Cargo.toml
```

Python 3.12.3, Capstone 5.0.7, pyelftools 0.33; compiler version is retained in
records. Builds are sequential. `--record` is only for packet authorship.
4,547 deterministic fixtures cover every class, empty/single/pair composites,
word/width boundaries, nested random trees (fixed seed), the tag-5 dimensions,
and 1,991 cases with an overflowing projection. Giant lengths are represented
as counts; no giant buffers are allocated. The oracle uses Python integers
with explicit u32 limits and compares each projection separately.

124 static controls reject each changed instruction, truncated helper bodies,
changed switch entries, and a truncated artifact through byte commitments.
These are integrity controls, not execution of mutated target code. Four
separately recompiled wrong Rust implementations must fail the same fixtures:
missing array length word, nonzero static tail, stride 31, and dynamic head 64.
`validation.txt` records the actual no-argument replay and crate test results.
The existing ABI crate tests remain unchanged. Coordinator owns full-suite
and catalogue validation.

## Remaining gaps

The original native enum/pointer layout, token normalization, allocation and
caller integration are not replaced by this safe semantic type. No captured
behavior was executed. Complete-function extents differ; panic dependencies,
Location placement, unwind metadata, integrated bridge and whole-ELF identity
remain open. No full-scope gate change is requested. Next bounded question:
recover the original checked-arithmetic panic specialization and enum layout
needed for a matching compiler-produced helper pair.

Final checks: `make doctor verify`, `make reproduce`, no-argument replay,
and all 19 existing ABI crate tests passed. Final overlap fetch was
`9228a69fadf2d3badc918016d2f1c26ffce01662`; no overlapping ABI crate changes.
