# RE-002 · alloy withdrawals trie root in node #115 (#3929, part p01)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured binary is read statically and never executed.

## Result

One uncompared `.text` FDE from the vendored-crates p01 list now has a same-length compiled
comparison window from a local rebuild (2,712 B, 2,572 B equal before relocation, instruction
sequence equal):

| Start | Bytes | Function |
|---|---:|---|
| `0x1439bc0` | 2,712 | `alloy_trie::root::ordered_trie_root_with_encoder::<alloy_eips::eip4895::Withdrawal, _>` (body of `alloy_consensus::proofs::calculate_withdrawals_root`) |

This is a compiled match with one differing callee, not a relocation-qualified match.
`census.json` lists every relocation field. 8 resolve to an equal callee, 4 to an equal import,
3 to equal data and 2 to a `core::panic::Location` with the same line, column and path below the crate.
The other 15 call `RawVecInner::do_reserve_and_handle`, and that callee differs: node #115 calls
`0x1437340` (127 B), a copy specialised for 1-byte elements, while the harness calls the generic
142 B instance. offline.log has the instruction diff. The function body itself is instruction-equal.

Attribution: `dependency = "vendored-crates"`, alloy-trie 0.9.5 / alloy-consensus 2.1.1 /
alloy-eips 2.1.1 (MIT OR Apache-2.0). This is upstream code, not first-party credit, and no gate changes.
The callers in node #115 are first-party (`0x29a6b90` evm, `0x41d5d90` storage, `0x5601e50` and
`0x5605ee0` abci).

## How it was identified (observation, then inference)

* Observation: the loop reads 48-byte items. It RLP-encodes three `u64` fields and one 21-byte
  string (a 20-byte address), adds each as a leaf keyed by the RLP index (`HashBuilder::add_leaf`
  at `0x14253c0`), then calls `HashBuilder::root` (`0x141fdb0`) and drops the builder
  (`0x143a860`). An empty slice returns `EMPTY_ROOT_HASH` (`0x457c40`).
* Inference: that is `ordered_trie_root` over `Withdrawal { index, validator_index, address, amount }`.
  The rebuild confirms it.

## What the pins show

* `bytes 1.11.1`, the node version (RE-002-node115-data-objects versions.tsv). With
  bytes 1.12.2 the same sources give a 2,111 B body that is about 0.29 similar. offline.log has
  this negative control. `smallvec` is pinned to 1.13.2 as well.
* `alloy-eip7702 0.6.3`, the node version. `ruint 1.20.0` and `alloy-eip2930 0.2.3`, as in
  [RE-002-i3929-p01-alloy-consensus-rlp](../RE-002-i3929-p01-alloy-consensus-rlp/).
* The harness is the harness of that packet plus two never-inlined callers of `calculate_withdrawals_root`.
  `diff -r` in offline.log shows the full difference, including the lock file.

## Other matches in the same build (not registered here)

The same build also matches FDEs on other part lists, so they are left to those workers:
`0x172e060`, `0x2986a70` and `0x59f9d70` (`SignableTransaction::encoded_for_signing`, p02);
`0x2987130` and `0x2987a00` (`RlpEcdsaDecodableTx::rlp_decode_signed`, p12); `0x2de6d90` and
`0x57db540` (`Block` drop glue, rust-core p05); and `0x5bd06a0` (`Option<ProofRetainer>` drop glue).

## Reproduce

    cd research/work-items/RE-002-i3929-p01-alloy-withdrawals-root/harness
    cargo +1.95.0 fetch
    CARGO_TARGET_DIR=$TGT RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline
    cd .. && python3 match.py --generate $TGT/release/deps --packet .
    python3 match.py --packet .
    python3 tools/register_census_delta.py research/work-items/RE-002-i3929-p01-alloy-withdrawals-root

All numbers are in [offline.log](offline.log).
