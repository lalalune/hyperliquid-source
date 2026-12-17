# RE-008 #3926 · Tree timeout admission and high QC rejection

Consensus, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0d3a1386b22e3ec78addb662bde22a9feed136b1. Independent MIT Rust.

## Reproduce

From root run
`bash research/work-items/RE-008-node115-block-certificate-caller/tree-admission/check.sh`.
[Offline log](offline.log) records toolchain, hashes, complete linked VA
disassembly for both FDEs, locked debug/release checks and expected
failures. Only reconstructed code runs. Synthetic data stays under work/.
No new dependencies. The standalone tree-next crate is a test oracle only.

## Findings

In [0x5960390,0x59608a8) neg overflow at 0x5960405 selects the tree
descriptor at TC+104. For non-null roots the nine words at rsp+80
are 1,0,root,height,1,0,root,height,count. The collector also calls
0x51354a0 at 0x4dffdd5, 0x4dfffa3 and 0x4e0001e (see sibling
timeout-admission). Maximum selection calls it at 0x5960598 and
0x59606c3 across the move to rsp. In [0x51354a0,0x51356c8) zero
remaining returns without a store. Otherwise the helper decrements
remaining, descends at +0x458, climbs at +0x370 using +0x454 against
+0x456, and visits separators before the +0x460+8i subtree. Key and
value strides are 20 and 80. The stores at 0x5135686 leave the next
leaf, zero and next index. Thus after a complete nonempty walk the
last leaf and its length survive alongside the original root and
height. High QC reuses this image at 0x5960722. Tag-only failure
forwards its remaining 71 bytes.

## Comparison

Previously only ring verification was connected. The caller's
timeout_verify.rs shares the stake and round checks, projects validated
trees via from_tree, and finds the exhausted cursor by right descent.
Pointers use one-based arena IDs throughout. tests/timeout_verify.rs
adds eleven tree cases through replay_rules and nested admission to
the 33 ring cases. Both profiles passed all 31 tests plus 2928 signed
and 2816 nested comparisons each. compare.rs independently advances
the nine-word state item by item and checks the separate Python
writer cursor from timeout-tree-order. Both profiles matched 36/36
complete results across 18 shapes and 382/382 payloads. Left descent,
zero index and cleared height each failed. Prior ring controls replayed.

Complete initialized snapshots only. Sparse shapes test traversal.
No native validity, malformed pointer behavior, scheduling, allocation,
compiled equality, masks, registration or gate claimed. Next connect
the per-row variant-two verifier at 0x5942cc0 to the reduction hook.
