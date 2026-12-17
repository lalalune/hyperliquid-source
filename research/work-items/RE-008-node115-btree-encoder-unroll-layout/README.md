# RE-008: Why the consensus BTree encoders are 18 bytes short of node #115

- Component ID: consensus
- Target release and full SHA-256: Linux x86-64 node #115, artifacts/node/115/hl-node,
  a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Source reference: the pinned ABI harness
  [consensus_encode.rs](../RE-008-node115-consensus-bincode-encode-byte-matches/consensus_encode.rs)
  plus [writers.rs](../RE-008-node115-consensus-signing/writers.rs), unchanged
- Claim status: observation (diffs, negative results) plus one bounded inference. No match, no gate.
- Scope: the four unmatched candidates registered by the signing packet. These are write_tree 0x51ff790
  (781 B target, 763 B source), write_set 0x542d2c0 (721/703), tree_size 0x5200190 (761/743) and
  set_size 0x542d860 (676/658). It covers only the block layout gap. Callee bodies, data and relocations
  are excluded.

## Reproduce

Static only. The captured binary is hashed and disassembled, never executed. Tools: rustc 1.95.0 (59807616e, LLVM 22.1.2),
GNU objdump, Python 3, and llc-22 (Ubuntu LLVM 22.1.8 from apt.llvm.org). llc is used only to recompile
rustc's own optimized IR with or without one added branch weight.

    python3 -B research/work-items/RE-008-node115-btree-encoder-unroll-layout/layout.py > /tmp/r.txt
    diff /tmp/r.txt research/work-items/RE-008-node115-btree-encoder-unroll-layout/results.txt

[results.txt](results.txt) holds the full normalized instruction diffs. Normalization masks branch and call
targets, RIP displacements and NOP padding only.

## Evidence (observations)

1. All four candidates are short by exactly 18 bytes. The rebuilt map and set VecWriter encoders contain the target's
   instruction sequence except one block-placement difference in the inlined LazyLeafRange::init_front
   leftmost-descent loop (height loop over edge[0], runtime-unrolled by 8 with a prolog remainder):
   * Target: when height & 7 == 0 the je goes to an out-of-line block that is 18 bytes long:
     mov rax,rbx (3), cmp rbx,8 (4), jae rel32 (6), jmp rel32 (5). For write_tree it is at
     0x51ffa22..0x51ffa34. The fall-through after the prolog is cmp rbx,8; jb exit. The post-descent
     block (xor ebx,ebx; movzx ecx,[node+len]; cmp; jb; jmp) is tail-duplicated into the
     unrolled-loop exit.
   * Rebuild: the height & 7 == 0 path stays inline and shares the cmp/jae block. There is no tail duplication.
2. The same out-of-line 18-byte block appears at 0x542d51e (write_set) and 0x520040e (tree_size).
   For set_size 0x542d860 the register-pattern scan used here was inconclusive, so that candidate was not inspected.
3. Negative results. None of these changes the layout: iter(), while let, try_for_each, keys().zip(values()),
   iterator len, range(..), enumerate, map, rev, codegen-units 1/16, panic=abort, debuginfo 1/2,
   target-cpu x86-64/x86-64-v2/generic, relocation-model pic, embed-bitcode,
   overflow-checks off, force-unwind-tables, lto off/fat, ThinLTO whole-program build with save-temps,
   linker-plugin-lto through rust-lld, external (extern "Rust") stubs, a two-crate generic bincode-style impl,
   LLVM tail-dup-size, tail-dup-placement(-aggressive)-threshold, tail-dup-pred/succ-size,
   unroll-runtime-epilog, ext-tsp placement, static-likely-prob or exit-block-bias.
   Opt-level 2/s, debug-assertions, x86-64-v3 and ext-tsp change other code and move further away.
4. The target's strings name rustc 1.95.0 (59807616e) and LLD 22.1.2 from the Rust checkout. These are the same
   compiler and LLVM as the rebuild.

## Implementation and comparison

[layout.py](layout.py) adds one branch_weights !{1, 7} to the prolog guard (br i1 %lcmp.mod.not) of the descent
loop in rustc's optimized IR and recompiles it with llc-22 -O3:

| Candidate | rustc object | llc, no weight | llc, guard 1:7 |
|---|---|---|---|
| write_tree 0x51ff790 | 763 B, ratio 0.9524 | 765 B, 0.9497 | 767 B, 0.9777 |
| write_set 0x542d2c0 | 703 B, 0.9477 | 705 B, 0.9448 | 707 B, 0.9755 |

The ratio is a normalized instruction-sequence similarity. It is not byte credit.

With the weight, the out-of-line guard block and the jb fall-through match the target exactly in both functions.
The remaining difference is the target's tail-duplicated post-descent block plus llc's trailing ud2. Greedy and
grid searches over single and combined weights on the other descent, lazy-init and unrolled-latch
branches did not reproduce that duplication. Weights on the pre-unroll latch in unoptimized IR
(opt-22 -O3) moved the code further away.

## Inference and unknowns

* Inference: the target's codegen had non-uniform branch probabilities on the B-tree descent. The
  most consistent explanation is profile data (PGO) or another source of branch weights that is
  absent from a plain rustc 1.95.0 build. This has not been shown. No PGO marker has been identified in the ELF.
  Source shape and the tested codegen flags are ruled out for this gap.
* Unknown: the exact weights or profile, and why the tail duplication happens. Also unknown is whether other
  unmatched first-party windows with runtime-unrolled loops share this cause.
* Consequence: with this approach these four candidates stay unequal in extent. No aligned-byte credit and no
  gate change are requested.

## Next question

Do already matched first-party windows that contain runtime-unrolled loops also show unweighted
placement? If they do, the weights are local to these functions (for example a cold_path or likely hint in a caller-visible
generic) and not global PGO. If they do not, a layout-normalized comparison mode (block-permutation-aware with
recorded masks) is needed to qualify these windows honestly.

## Addendum: matched windows and LTO pipelines (answers the next question in part)

[lto_probe.py](lto_probe.py) writes [lto-results.txt](lto-results.txt). It is static and reads only the hashed target.

    python3 -B research/work-items/RE-008-node115-btree-encoder-unroll-layout/lto_probe.py /tmp/ltop > /tmp/l.txt
    diff /tmp/l.txt research/work-items/RE-008-node115-btree-encoder-unroll-layout/lto-results.txt

Observations:

1. The target out-of-line block shape `mov r,r2; cmp r2,8; jae rel32; jmp rel32` occurs 2,148 times in the
   target .text. 689 already raw-equal windows contain it. Most are Rust sysroot monomorphizations rebuilt by the
   Wave 20 harness (367), including `btree::map::Iter::next` at 0x23856c0 and 0x23858f0. That harness uses no
   profile: release, opt-level 3, overflow-checks, lto = "thin", codegen-units 1, 2 or 16
   ([build.sh](../RE-002-node115-wave20-sysroot-mono-census/harness/build.sh)).
2. The non-LTO rustc object built by layout.py never contains the shape in either encoder.
3. The same encoder source built as a cargo lib + bin with lto = "thin" codegen-units=1, or lto = "fat", does
   contain it in the map encoder (offset 624; target 658). Those builds also change other code: the map encoder
   shrinks to 734 or 732 B (target 781 B). The lazy-front flag (`mov cl,1` / `test cl,1`) and one panic call
   (`lea rdi,[rip+R]; call`) are folded away. ThinLTO with codegen-units=16 gives 813 B and no shape.

Inference (replaces the PGO inference above as the leading explanation, still unproven): the tail duplication
comes from the LTO post-link pipeline, not from profile data. Matched windows built without profile data show
the shape. Correction to negative result 3: the fat and ThinLTO builds do change this layout. They also
change the other code, so they were not counted as closer by the earlier ratio test.

Unknown: which build arrangement keeps the lazy-front check and panic path while getting the post-link layout.
Candidates are the crate split (the encoder generic instantiated in a downstream crate, with the writer in a
third crate), codegen-unit partitioning of the first-party crate, and `#[inline]` attributes on the bincode
writer methods. No match yet, no byte credit, no gate change.

## Addendum: LLVM pipeline replay (opt-22)

[pipeline.py](pipeline.py) writes [pipeline-results.txt](pipeline-results.txt). It runs rustc unoptimized
bitcode for the unchanged harness through new-PM pipelines with opt-22 and llc-22.

Observations:

1. default<O3> (P1) reproduces the non-LTO rustc object to within 2 bytes. The ThinLTO pre-link plus post-link pair
   (P2) reproduces the cargo ThinLTO build (732 B map, shape at offset 624). The replay is therefore a usable,
   fast stand-in for both builds.
2. The target keeps a loop-invariant `test cl,0x1` in the iteration loop header at 0x51ff800. That test is the
   root.is_some() flag, computed before the exit taken when the length is 0 or the root is null. P1 and the
   pre-link-only P5 keep it. P2 removes it. Bisection puts the first removal at thinlto<O3> pass 5, ipsccp.
   Removing ipsccp from the dumped post-link pipeline does not keep the test, because later passes fold it too.
3. No pipeline puts branch_weights on the runtime-unroll prolog guards (lcmp.mod).

Inference: a plain ThinLTO post-link pass over this source is contradicted for 0x51ff790. The target keeps a
test that any thinlto<O3> run removes, but it also has the out-of-line guard placement that only the post-link
runs produce. The code is closest to a single default<O3> pipeline plus a placement difference in the
first descent loop. Unknown: the source of that placement. The leading candidates are a source difference
that blocks the fold (for example a different BTreeMap iter or len path in the real bincode impl), or machine
block placement inputs outside these pipelines. No byte credit, no gate change.

## Addendum: codegen-unit partition replay closes the layout gap for write_tree and write_set

[cgu_split.py](cgu_split.py) writes [cgu-split-results.txt](cgu-split-results.txt). It is static. It starts from
the same rustc 1.95.0 unoptimized bitcode as pipeline.py and emulates the rustc ThinLTO codegen-unit
partitioning with llvm-extract-22. Module A holds the two encoder monomorphs plus a chosen set of BTree helper
monomorphs, and module B holds everything else. Each module runs thinlto-pre-link<O3> alone, the two are linked
with llvm-link-22, thinlto<O3> runs once on the result, and llc-22 emits code with
-trap-unreachable -no-trap-after-noreturn.

    python3 -B research/work-items/RE-008-node115-btree-encoder-unroll-layout/cgu_split.py /tmp/cgus > /tmp/c.txt
    diff /tmp/c.txt research/work-items/RE-008-node115-btree-encoder-unroll-layout/cgu-split-results.txt

Observations:

| Pre-link module A (besides the two encoders) | write_tree 0x51ff790 | write_set 0x542d2c0 |
|---|---|---|
| no split (single module, as P2) | 734 B, 0.9174 | 675 B, 0.9091 |
| nothing | 763 B, 0.9524 | 703 B, 0.9477 |
| next_kv (both monomorphs) | 781 B, 0.9945 | 721 B, 0.9939 |
| next_kv + into_kv | **781 B, 1.0000** | **721 B, 1.0000** |
| next_kv + next_leaf_edge | **781 B, 1.0000** | **721 B, 1.0000** |
| next_kv + into_kv + Iter::next | 797 B, 0.3651 | 671 B, 0.6949 |
| next_kv + into_kv + init_front | 763 B, 0.9524 | 703 B, 0.9477 |

1. For the two 1.0000 partitions the compiled section has the exact target extent, and every byte outside
   relocation fields equals node #115: 781 of 781 bytes with 28 relocation bytes masked (7 fields) for
   write_tree, 721 of 721 with 24 masked (6 fields) for write_set. "Other differing bytes 0" in the results
   file is a raw byte comparison, not the normalized ratio.
2. The relocation fields resolve in node #115 to w_u64_vec 0x5822910, w_addr20_vec 0x58221e0, the two panic
   Locations 0x64a3718 (navigate.rs line 534 col 47, next_kv().ok().unwrap()) and 0x64a2068 (navigate.rs
   line 161 col 36, init_front().unwrap()), and the GOT slot 0x64df830 used for core::option::unwrap_failed.
   The results file lists each field.
3. The lazy-front flag test (test cl,0x1) and its panic are kept. Iter::next and init_front reach the encoder
   only through post-link inlining, after ipsccp. That is why the flag that every single-module ThinLTO run
   folds survives here.
4. In the target, 1,224 of the 1,450 8x-unrolled pointer-chase loops in .text have the out-of-line prolog
   guard, and 109 of them follow a kept flag test. Seven kept-flag loops are inside already raw-equal windows,
   including the ThinLTO-harness BTreeSet<[u8; 20]> PartialEq::eq 0x52409f0 and Iter::cmp_by 0x51c88a0.
5. The script then runs the same partition (A = the four encoder monomorphs + next_kv + into_kv) on the bincode-fork
   [write.rs](../RE-008-node115-consensus-signing-bindings/write.rs) with the signing-bindings flags. All four
   candidates reach the exact extent and differ from node #115 only inside relocation fields: write_tree
   0x51ff790 781/781 (28 B masked), tree_size 0x5200190 761/761 (28), write_set 0x542d2c0 721/721 (24) and
   set_size 0x542d860 676/676 (28).

Inference: node #115 was built with ThinLTO, and in the consensus crate CGU partition the encoders shared a
codegen unit with the next_kv and into_kv/next_leaf_edge monomorphs but not with Iter::next or init_front. This
replaces the PGO and "placement outside these pipelines" inferences above. -no-trap-after-noreturn is what
removes the extra trailing ud2 from llc. Whether the rustc target machine sets it this way was not checked
separately.

Relation to the registered windows: these four windows are already registered with aligned comparisons by
[RE-008-node115-consensus-tree-writers](../RE-008-node115-consensus-tree-writers/README.md) (commit 536c26091),
which builds with a real rustc `-Ccodegen-units=2 -Clto=thin` split. This replay is independent and adds the
mechanism: which monomorphs must share the pre-link unit (next_kv plus into_kv or next_leaf_edge) and which must
not (Iter::next, init_front), with controls for each choice.

Unknowns and limits: the replay emulates CGU placement with llvm-extract; it is not the rustc partitioner. Which of
into_kv or next_leaf_edge shared the unit is not determined, because both give identical bytes. Relocation fields
are compared through their target values, not linked. No new byte credit and no gate change are requested here.

## Corrections (review findings, 2026-12-17)

These restate earlier claims in this packet to match the committed outputs. The sections above are kept as written.

1. Commit 3d8a039a7 (lto-results.txt). Its title said ThinLTO, not PGO, reproduces the tail-dup shape. The
   committed rows show: ThinLTO and fat LTO (cg1) give the tail-dup block shape in the map encoder only, at
   offset 624 against the target 658. No LTO build gives it in the set encoder (every set row has
   `block-shape offsets []`). Those builds also drop the lazy-front check and one panic call (map 734/732 B
   against 781 B). PGO was not excluded by any measurement in that commit.
2. Commit bbaea80fe (pipeline addendum, item 1). P2 approximates the cargo ThinLTO map encoder only: P2 gives
   732 B against 734 B for lto=thin cg1 (the 732 B / offset 624 pair equals the lto=fat cg1 row). P2 does not
   reproduce the set encoder (P2 673 B, ratio 0.9057; lto=thin cg1 set 659 B, ratio 0.7273). It is not a stand-in
   for both builds. ipsccp is the first bisected pass that removes the `test cl,1`; it is not the sole cause,
   because P2 without ipsccp also loses the test.
3. Commit 3363a241b (results.txt). The 1:7 guard weight reproduces the guard-block placement only. The guard
   instructions were already in the rebuild and only move, so the 18-byte block is not the extent gap. After
   weighting the gap stayed open at 14 B per function (write_tree 767/781, write_set 707/721). results.txt and
   layout.py cover only write_tree and write_set. The statements in Evidence item 2 about tree_size (0x520040e)
   and set_size had no committed comparison output there and are unverified in that file. The later
   cgu-split-results.txt is the committed comparison for all four (tree_size 761/761, set_size 676/676, only
   relocation fields differ).

