# RE-009 #3910 · `analyze_legacy` of revm-bytecode, the last callee of storage without a window

- Component: `foundation`, dependency `vendored-crates`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run. Nothing built is run.
- Toolchain: rustc 1.95.0, opt-level 3, thin LTO, overflow checks, x86-64 Linux.
- Claim: observation for the bytes, inference for the unit split. One new byte window, no gate change.

## Question

[storage-closing-table](../RE-009-i3910-storage-closing-table/README.md) lists one function that storage code calls and that had no window:
`0x5bde030` (1,346 bytes), called by the contract reader `0x3916520`. Is it `analyze_legacy` of revm-bytecode, as its panic positions say?

## Result

Yes. Unchanged revm-bytecode 41.0.0 compiles to it.

| Checked against #115 | Result |
| --- | --- |
| Body | 1,346 of 1,346 bytes equal; the 36 relocation fields are placed without reading the window |
| FDE program, CIE, personality, LSDA, `.eh_frame_hdr` entry | equal ([unwind/results.tsv](unwind/results.tsv)) |

Fields by rule: `content` 29, `witness` 4, `near` 2, `beside` 1. The rules are those of
[raw-equal wave 3](../RE-009-node115-storage-4of4-dec24-raw-equal-wave3/README.md), with two additions in [verify.py](verify.py):

- A panic Location is compared by the text it names. The older rule compares the whole string section, which holds two paths here.
- `beside`: #115 has four equal Locations for `bitvec/src/vec/api.rs`. The one next to the five Locations of this object that
  `content` places is taken. All five must agree.

`near` is a guess about link order: both fields call the copy of `RawVecInner::do_reserve_and_handle` nearest to the window, of 35 copies.

## The unit split

The source gave the right instructions at once, but with other registers or 13 other bytes in one cleanup block. That
depends on which functions rustc puts in one codegen unit with `analyze_legacy`. The groupings seen in trials:

| In its unit | Result |
| --- | --- |
| without `BitSpan::elements` | 1,347 bytes |
| with `elements`, without the `raw_vec` helpers | 1,330, or 1,346 with two checks in the other order in one cleanup block |
| with `elements` and `raw_vec`; `Vec::reserve` and `BitPtr::frozen_write_bit` elsewhere | **equal** |
| the same, but with `frozen_write_bit` | 1,340 bytes |
| everything (one unit) | 1,361 bytes |

#115 agrees with the third row: `finish_grow` (0x5bde5a0) and `do_reserve_and_handle` (0x5bde690) follow in the same order as in the object.

To get this split, `verify.py` compiles a scratch copy of the crate with four units and **three added, unused modules**. They are
a build device. rustc merges the smallest units first, and their size steers that; no published line changes. With 130, 145 and 160
statements in each module the result is the same. What gives the node this split is not known.

## Limits

- Panic positions in #115 fit bitvec 1.0.1, not 1.1.1 ([bitvec-proof](../RE-002-node115-dep-vendored-crates-bitvec-proof/README.md)). The build uses the
  vendored 1.1.1. A trial with 1.0.1 and const-hex 1.14.0 gave equal code outside the relocation fields too, so this function
  does not tell the versions apart.
- The two builds of a run use different scratch folders. The hashes that come from the folder are removed from symbol names.
- Behaviour is not tested here.

## Reproduce

    p=research/work-items/RE-009-node115-storage-4of4-dec24-analyze-legacy
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # four builds, about 25 seconds
    python3 -m unittest tests/test_storage_4of4_dec24_analyze_legacy_115.py

[offline.log](offline.log) is the output of the second command.
