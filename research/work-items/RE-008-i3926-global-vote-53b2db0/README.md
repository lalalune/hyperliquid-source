# RE-008 / #3926 — VoteGlobalAction in the two consensus state writers

Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference fe3cb2e3e6458ea72f1e93535bfaa52a2fd1c5cd. Partial identity evidence
for consensus, reusing the repository's independently written action model.
What is the V134 payload in the two UniqueKeyStateC serializers?

## Evidence

The #115 .eh_frame extents are ELF VAs with exclusive ends. Each is
9,445 bytes. Image.at maps code and data through their ELF sections.
The two callers are identified by the qst/vts state writers in
RE-008-i3926-vote-state-5366180. The allocation is for their consensus
use. The vote type is shared with action-wire.

| Caller | Call | Payload | Table | Inferred writer |
| --- | --- | --- | --- | --- |
| 0x5369f10 | 0x536a031 | 0x53b2db0..0x53b5295 | 0x922cb4 | buffered |
| 0x536b400 | 0x536b517 | 0x53b52a0..0x53b7785 | 0x922e7c | vector |

Both dispatchers subtract 20 from the first qword, choose index 77
on unsigned underflow, and index a 114-entry table of signed offsets
relative to the table. See 0x53b2dbe..0x53b2de1. The variant name
VoteGlobalAction occurs at 0x454da0. Index 77 is DD (SetBole), consistent
with the nested tag described by RE-008-alt-global-votes. The caller's
V134 was a layout model. This resolves its serializer in both contexts.

## Implementation and comparison

build.sh stages clean copies of the locked RE-010-alt-action-serializers
harness and src/node115-alt-trading-action-serialize. main.rs pins only
the two Rust serializers. No node execution or edits to the shared crate.
The unmodified model produced two 9,377-byte bodies. The first differences
in the branch structure led to the following changes in types.patch.

* The M arm calls an out-of-line writer at 0x53b34d4. Z instead passes
  CValidator, length ten, at 0x53b3a7b..0x53b3a94. Moving the two newtypes
  between the model modules, with re-exports, reproduces the inline choices.
  Broadcaster is a model name. Its buffered body qualifies against the
  114-byte H160 writer already recorded at 0x57c71f0, while its vector
  body differs in extent from 0x57c7270 (114 vs 90).
* Two different shared endings occur at 0x53b4b78 and 0x53b4202.
  The branches with displacement fields at +2958 and +4002 lead there
  from tt and qq respectively. We use NonZeroU64 for the gg/tt pair,
  consistent with the separate decoder model, and the existing Quantity
  newtype for qq.u, rr.o and ss.o. Using plain u64 for tt.r and qq.u in
  the otherwise adjusted model gets the right size but leaves four
  differences at +2958, +2959, +4002 and +4003. The field grouping is
  evidenced by those branches. The precise types and original Rust module
  locations are inferences.

Two target FDEs, one distinct unlinked code body, two compiler symbols.
The two windows have 15,617/18,890 raw equal bytes and 15,578/15,578
equal outside 414 four-byte ELF object fields each. No raw-equal windows.
bodies.bin stores the Rust code once. census.json retains the raw difference
offsets, full hashes and actual relocation records. The 284 PC32 fields
per writer address 283 literal references and the table. All literals
and all 114 table entries agree with the objects. The 130 PLT32 fields
per writer are calls to FDE starts. Only those real fields are masked.
A rotated table, a flipped bit at first, middle and final unmasked bytes,
and a one-byte truncation are negative controls.

The parent bytes and tables alone cannot assign the compiler symbols.
Each writer gives 75 distinct callee symbols with one observed destination
per symbol. Comparing the exact helper symbols in the same build yields
23 qualifying bodies vs 2 for the other candidate at 0x53b2db0, and
20 vs 1 at 0x53b52a0. The selected pairs have 52 and 55 extent mismatches
respectively. census.json records each selected helper, both lengths and
both hashes. This is a discriminator, not proof of the linker placement.
No helper or second candidate receives additional byte credit.

The two scratch paths gave different symbol disambiguators. The initial
census comparison failed on those names and the helper sort order. The
persisted report sorts by destination and omits the trailing Rust 17h
hash from display names only. offline.log retains the local names. All
lookups use full symbols, and neither code nor operand bytes are changed.

## Reproduce

From the repository root on Linux x86-64, with new scratch directories.
Rust 1.95.0, opt-level 3, ThinLTO, 16 CGUs, overflow checks, vendored
serde 1.0.229 and rmp-serde 1.3.0. The reader is the repository's
RE-010-alt-action-serializers/rebuild.py. offline.log records the builds
and static checks, including the original model control.

```sh
d=research/work-items/RE-008-i3926-global-vote-53b2db0
for i in 1 2; do
    bash "$d/build.sh" "work/gvote$i"
    python3 -B "$d/census.py" "work/gvote$i"
done
bash "$d/build.sh" work/gvotecontrol control
python3 -B "$d/census.py" work/gvotecontrol --control
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

## Results and limitations

This covers the two observed vote-state calls. The nested action and
serializer helpers, data outside these references, link placement, vtables,
unwind programs, LSDA and execution behavior remain open. No gate change.
Next examine the mismatched newtype-variant helpers behind the first arm.
