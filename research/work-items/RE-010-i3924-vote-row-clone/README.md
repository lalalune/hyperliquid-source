# RE-010 #3924: clone of a vote row (0x5152bb0) and its BTreeMap clone_subtree (0x5230300)

- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim: two complete .eh_frame FDEs match a rustc 1.95.0 rebuild in every byte outside their relocation fields:
  0x5152bb0..0x5152cf7 (327 B, 295 raw-equal, 9 relocations) and 0x5230300..0x5230944 (1,604 B, 1,432 raw-equal,
  43 relocations). Both are library code (derived or tuple Clone, and alloc's clone_subtree), registered with component
  foundation and dependencies rust-core and rust-alloc, as the matching P2 pair clones of RE-010-i3919-exchange-l1map-row-clones are.
- Static ELF reads and an offline build only; the node was not executed.

## Observations

- 0x5152bb0 clones a 0x110-byte value: an Option of a 0xf0-byte enum at +0 (None is tag 0x86; the Some arm calls
  0x5203f60, registered as VoteGlobalAction::clone) and an L1Map at +0xf0 (ring form: VecDeque clone 0x583df00; tree
  form, cap niche i64::MIN: 0x5230300). Unwinding drops the first field with 0x51c4790 (VoteGlobalAction drop).
- 0x5152bb0 has two call sites, both in 0x521b040 (owner table: sysroot:alloc), so the row is a BTreeMap value.
- 0x5230300 has five call sites: 0x5152bb0, two self-recursive calls, 0x50f43bc and 0x561d94e.
- verify.py records the node address every relocation field reaches and checks that each compiled symbol reaches exactly
  one address, that no two symbols share one, that named callees (VecDeque clone, clone_subtree, _Unwind_Resume) reach the
  expected FDEs, and that 0x5203f60 and 0x51c4790 are reached only by the VoteGlobalAction clone and drop symbols.

## Rebuild

harness/ is an MIT cdylib. VoteGlobalAction and its L1Map come from the model in RE-001-node115-alt-vote-ordering/src
(included with path attributes); P2 is the stand-in pair of maps (L1Map<u64, u64>, L1Map<u64, [u64; 3]>) of the i3919
packet. The row is struct Row { cur: Option<VoteGlobalAction>, m: W<VoteGlobalAction, P2> } with derived Clone, where
W(Rep) is the ring-or-tree map of i3919 types.rs, defined in a second crate (harness/l1). Build:
cargo +1.95.0 rustc --release --offline --locked --lib -- -Csave-temps -Csymbol-mangling-version=v0, thin LTO,
overflow checks, 16 codegen units, CARGO_INCREMENTAL=0.

What decided the shape (bounded probe results, not recovered source):

- In local probes (not part of this packet's log) W defined in the same crate gave a clone of the same length that keeps
  the cloned map in memory and stores it before the memcpy of the first field. With W in a second crate the map is split
  into a register word and a 24-byte temporary and stored after the memcpy, as in the node.
- The crate name and the build form decide the codegen-unit split (local probes): the matching instance, which calls
  VoteGlobalAction::clone, comes from unit 01, and another unit holds a much larger instance with that clone inlined.
  With RUSTFLAGS applied to every crate (cargo build) only the inlined instance appeared, so the build passes the flags
  to the final crate only (cargo rustc).
- A tuple and a derived struct give the same code, so the owning crate is not known; the window is tagged rust-core.

## Commands

- python3 research/work-items/RE-010-i3924-vote-row-clone/verify.py (replay against the node)
- python3 research/work-items/RE-010-i3924-vote-row-clone/verify.py --build (fresh offline rebuild equals rebuilt.hex)
- python3 tools/run_tests.py --only tests/test_action_dispatch_i3924_vote_row_clone_115.py

offline.log holds the output of verify.py --write.

## Unknowns

- P2 is a stand-in; a match fixes sizes, offsets and copy order, not the type names. The map key and the row type's
  owner are not identified.
