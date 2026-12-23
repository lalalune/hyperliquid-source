# RE-009 #3923: bridge invalidation-message token fold (0x3d3a240)

- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim: the complete .eh_frame FDE 0x3d3a240..0x3d3a35f (287 B, 267 raw-equal, 5 relocation fields) equals a
  rustc 1.95.0 rebuild in every byte outside its relocation fields. It was unregistered on origin/main.
  Component bridge, matching its registered caller 0x3da7c40 (node115-i3917-bridge-messages-3da7c40).
- Static ELF reads and an offline build only; the node was not executed.

## Observations (offline.log)

- callers.py: the only call is at 0x3da7cf4 in 0x3da7c40 (283 B, the message-array token conversion of
  RE-011-node115-bridge-identity-batch-8), itself called from 0x44e6c40.
- The fold is IntoIter<[u8; 32]>::fold for map(|h| Token::FixedBytes(..)) extending a Vec<Token> of 40-byte
  elements: one 32-byte allocation per item, tag 1, capacity and length 32 (model and Token layout of the RE-011 packet).
- variant.py: in one build, the element written h.to_vec() (the RE-011 probe form, which that packet left with 19
  differing bytes) gives a 287-B fold that differs; Vec::from(h) and h.into() give the matching body. In the
  matching form the 32-byte value is moved to a stack temporary before the allocation and the input pointer is
  advanced after the copy, as in #115.

## Rebuild

harness/ is an MIT cdylib copied from RE-011-node115-bridge-identity-batch-8 (Token model, codegen-units 2, thin LTO,
overflow checks, crate name kept) with three entry points, one per spelling, and the vendored jemallocator patch table.
With only the Vec::from entry point the fold is inlined into its from_iter, so the harness keeps all three.
Build: cargo +1.95.0 rustc --release --offline --locked --lib -- -Csave-temps -Csymbol-mangling-version=v0.

## Commands

- python3 research/work-items/RE-009-i3923-bridge-message-token-fold-115/verify.py --self-test (replay + controls)
- python3 research/work-items/RE-009-i3923-bridge-message-token-fold-115/verify.py --rebuild (fresh build equals bodies.bin)
- python3 research/work-items/RE-009-i3923-bridge-message-token-fold-115/variant.py (three spellings)
- python3 research/work-items/RE-009-i3923-bridge-message-token-fold-115/callers.py (call sites)
- python3 tools/run_tests.py --only tests/test_bridge_message_token_fold_115.py

## Unknowns

- Vec::from(h) and h.into() give identical code; which one the source uses is not known. The ABI library name of
  Token is inferred (RE-011). The caller 0x3da7c40 is not claimed or checked here (it is registered from RE-011).
