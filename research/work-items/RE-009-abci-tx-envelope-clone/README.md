# RE-009 (#3923): clone of the EVM transaction envelope in node #115

Target: node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| range | bytes | outside relocation fields | raw equal | function |
| --- | --- | --- | --- | --- |
| `0x41f8060..0x41f91b6` | 4,438 | 4,166/4,166 | 4,176 | `<EthereumTxEnvelope<TxEip4844> as Clone>::clone` |

The source is alloy-consensus 2.1.1 (vendored in `src/node115-db/vendor`), compiled with Rust 1.95.0, ThinLTO and
overflow checks. `src/main.rs` only has two users that keep the derived clone alive. All 68 relocated fields lead to
function starts, equal constants or an equal jump table, and the six called Rust functions that the build contains
(`Vec::clone`, `OnceLock::initialize`, `handle_error` and three panics) equal their targets too.

## What the result does not show

- The body depends on how the build orders its codegen units, and that order depends on the crate name. The name
  `archive-pair-drop` (taken over from `RE-009-i3910-archive-pair-drop`, whose manifest this one starts from) gives
  this body. Ten other names gave a 4,346-byte body in which one capacity check of a `Vec` clone is folded. The match
  therefore identifies the function and its source, not the crate graph of the node.
- The callers `0x41b9500`, `0x41c7ed0` and `0x462e6d0` are not rebuilt here.
- Nothing from the node was executed, and no completion gate changes.

## Reproduce

    P=research/work-items/RE-009-abci-tx-envelope-clone
    bash $P/build.sh work/txenv                 # about 80 seconds
    python3 -B $P/compare.py $P 'work/txenv/release/deps/archive_pair_drop-*.rcgu.o'
    python3 tools/run_tests.py --only tests/test_abci_tx_envelope_clone_115.py

`compare.py PACKET` without objects rechecks the saved comparison. Its controls change single bytes outside the
relocation fields and expect a refusal.
