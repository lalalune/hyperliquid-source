# RE-001 node 115: BTreeMap<Row, ()> clone_subtree of the vote row (0x521b040)

- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim: one complete .eh_frame FDE, 0x521b040..0x521b4c6 (1,158 B), matches a rustc 1.95.0 rebuild in every byte
  outside its relocation fields (1,023 raw-equal, 34 relocation fields; offline.log). Library code (alloc's
  BTreeMap clone_subtree), registered with component foundation and dependency rust-alloc, like the vote-row clone
  packet it builds on.
- Static ELF reads and an offline build only; the node was not executed.

## Observations

- 0x521b040 is a key-only clone_subtree: leaf 0xbc0 B, internal node 0xc20 B, eleven 0x110-byte keys at +0, parent at
  +0xbb0, len at +0xbba, edges at +0xbc0. Each key is cloned by a call to 0x5152bb0 into a stack temporary.
- 0x5152bb0 (registered, RE-010-i3924-vote-row-clone) clones the vote row (Option<VoteGlobalAction>,
  L1Map<VoteGlobalAction, P2>); that packet records that both of its call sites lie in 0x521b040.

## Rebuild

harness/ is the RE-010-i3924-vote-row-clone harness (MIT) with one extra line in keep():
`<BTreeMap<Row, ()> as Clone>::clone`. Build as there: cargo +1.95.0 rustc --release --offline --locked --lib --
-Csave-temps -Csymbol-mangling-version=v0, thin LTO, overflow checks, 16 codegen units, CARGO_INCREMENTAL=0.
The instance comes from unit 01 with the Row clone kept out of line, as in the node. The verify.py relocation binding
checks that the Row clone symbol reaches 0x5152bb0, the recursive calls reach 0x521b040 and _Unwind_Resume 0x63f0a50.

## Commands

- python3 research/work-items/RE-001-node115-alloc-vote-row-set-clone-subtree/verify.py (replay against the node)
- python3 research/work-items/RE-001-node115-alloc-vote-row-set-clone-subtree/verify.py --build (fresh offline rebuild equals rebuilt.hex)
- python3 tools/run_tests.py --only tests/test_node115_alloc_vote_row_set_clone_subtree.py

offline.log holds the output of verify.py --write.

## Unknowns

- BTreeSet<Row> and BTreeMap<Row, ()> give the same instance; which one the node uses is not known.
- P2 is a stand-in (see RE-010-i3924-vote-row-clone); the row type owner is not identified.
