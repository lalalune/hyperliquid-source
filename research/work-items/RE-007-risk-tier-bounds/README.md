# RE-007 #3916 · Margin tier bounds at 0x3cd80d0

Risk, Linux x86-64 node #115, artifacts/node/115/hl-node.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repository base `c5ea6f6edcc84c37e7e71f358b603667c580d9f9`. MIT.
The Rust adapts RE-007-i3916-risk-rebuild-range-abi/probe.rs and reuses
src/clearinghouse/src/margin_tiers.rs. The replay imports that packet's
compiler reader and guard checker, plus RE-007-risk-margin-bin's ELF and
unwind readers. These are local static experiments with the Rust sysroot.

## Result

The earlier 437-byte candidate had a different guard and 22 differing
non-relocation bytes in its output stores. Can the entire control flow
and the order of the stores be reproduced simultaneously?

The new default build pairs **135 of 135 instructions** in order, including
all 30 local transfers to corresponding instruction boundaries. The
complete source STT_FUNC is **448 bytes**. The target .eh_frame FDE covers
**450 bytes** at ELF VAs [0x3cd80d0, 0x3cd8292). This is one registered
extent mismatch with zero aligned-byte credit. There is no whole-function
mask or padding and no gate change.

## Observations

* See offline.log for both bodies in hex, full FDE caller bounds, direct call
  sites and the seven operand checks. The .text E8 scan checks each candidate
  against a linear decode from its containing FDE start. Nine direct sites
  include backstop 0x38b532d and maintenance 0x38b54dd. This is a call-path
  attribution for a generic selector. Indirect callers remain unmeasured.
* Input RDX addresses two 16-byte bounds. The comparisons at 0x3cd8106
  and 0x3cd812a use the upper key at +24. In the source, the upper pointer
  lives in r15 and the flat lower index in r12. In the target they exchange
  registers. The 17 affected instructions are listed in records.json.
  Each memory compare with [r12] needs one SIB byte more than [r15].
  Source offsets 54 and 89 correspond to target 54 and 90. The checker
  compares branch destinations by instruction index and verifies the operand
  exchange only over the live region. The save and restore order agrees.
* Source and target CIE agree. The default CFA advance_loc2 goes 405
  bytes versus 407. The remaining difference is four trailing zero bytes
  in the object CFA program. No personality, LSDA or vtable is used here.
* Each of the five direct calls has an actual PLT32 field in both builds.
  The two deque partition functions at 0x4550ee0 (228 bytes, through)
  and 0x45510d0 (226 bytes, below) match raw, including both instantiations
  of each. Tree search 0x35c14a0 matches 1357 of 1429 bytes raw and
  all 1357 outside 18 object RELA fields. Its internal data and calls
  remain separate. No helper is re-registered.
* The last PC32 field selects Location 0x6484f70. Its RELATIVE path at
  0x44d3f6 identifies core slice/index.rs line 1020 column 51, and the
  source tuple has the same length, line and column. GOTPCREL selects
  slot 0x64df570, whose RELATIVE addend is 0x16817e0 (200-byte FDE).
  These are observed bindings. The source panic symbol is slice_index_fail.
* The compact control keeps the prior bound partition and uses the same
  optional flat iterator construction as the new default. The 35-byte
  prefix matches. After the guards (source +87, target +100), 326 of 350
  bytes agree raw and all 322 outside seven four-byte RELA fields agree.
  This includes the tag-first store at 0x3cd8257. The control is preserved
  at offset 448 of bodies.bin. It gets no second window.

## Interpretation and checks

For valid Bound tags 0, 1 and 2 (included, excluded and unbounded), the
static guard certificate splits 27 tag/order triples into 22 continuing
and five rejected cases. Reversed finite endpoints and equal excluded
endpoints return tag 0 before searching. An equal mixed pair may yield a
valid empty iterator. The flat branch computes two partition points,
checks their order, then emits the ring iterator with tag 1. The tree
branch emits tag 2. Names, original source structure, flags and ownership
beyond the observed margin callers remain inferred.

Each build mode tests 5,292 endpoint/storage combinations against filtered
borrowed rows in reverse order, including both empty stores, every split
of an eight-element deque, an internal tree, zero and u64::MAX.
Eleven source mutations and seven target operand mutations must fail.
All tests run on authored Rust. No captured binary executes.

## Replay

Run at the repository root with Linux x86-64, rustc 1.95.0, readelf,
Python 3.12, pyelftools and Capstone 5.0.7. offline.log records the versions
and compiler options including the experimental simplifycfg sink setting.
Two independent object reads check the repeated build for each mode.

```sh
p=research/work-items/RE-007-risk-tier-bounds
bash "$p/run.sh" > work/tier-bounds.log
sed -E 's/finished in [0-9.]+s/finished/' work/tier-bounds.log | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

To regenerate the two payloads use `bash "$p/run.sh" --write`. Registration
uses `python3 -B "$p/register.py"` followed by `make catalogue`.
The next question is whether moving validation across the original generic
map boundary restores the register allocation. The panic body, tree
dependencies, exact link placement and full risk denominator remain open.
