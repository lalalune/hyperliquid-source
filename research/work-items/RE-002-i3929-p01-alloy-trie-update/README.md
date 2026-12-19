# RE-002 · alloy-trie HashBuilder::update in node #115 (#3929, part p01)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured binary is read statically and never executed.

## Result

Three uncompared `.text` FDEs from the vendored-crates p01 list now have a same-length compiled
comparison window from one local rebuild (65,004 B, 61,284 B equal before relocation). All three
have the instruction sequence of one compiled body:

| Start | Bytes | Equal before relocation | Function |
|---|---:|---:|---|
| `0x141ff10` | 21,668 | 20,307 | `alloy_trie::hash_builder::HashBuilder<K>::update` |
| `0x1441bc0` | 21,668 | 20,347 | same body |
| `0x5bc6d00` | 21,668 | 20,630 | same body |

These are compiled matches with differing callees, not relocation-qualified matches.
`census.json` lists every relocation field: data, imports and `core::panic::Location`
references (line, column and path below the crate) are all equal. The differing callees are
`tracing::__macro_support::__is_enabled`, `tracing_core::dispatcher::get_default` and
`HashMap::insert` in all three copies, plus `RawVecInner::do_reserve_and_handle` in
`0x141ff10`, where node #115 calls a copy specialised for 1-byte elements (`0x1437340`).
Those callee bodies are not part of these windows.
The node has three copies because three crates instantiate the generic function. One body is
registered for each copy, as the project rule allows for copies whose callees differ.

Attribution: `dependency = "vendored-crates"`, alloy-trie 0.9.5 (MIT OR Apache-2.0). This is
upstream code, not first-party credit, and no gate changes.

## What made it match (observation and inference)

* `bytes 1.11.1`, the node version (RE-002-node115-data-objects versions.tsv). Earlier builds
  with bytes 1.12.2 did not match. Those builds are not logged in this packet.
* The `with_updates` path must be reachable (the harness enables it), otherwise the
  `updated_branch_nodes` code is removed and the body is about 18.5 KB.
* Observation: the node calls the old value `Arc<Vec<B256>>::drop_slow` (the `hashes` of a
  replaced `BranchNodeCompact`) through the GOT. Copy `0x141ff10` reaches `0x1437150`, the
  other two reach `0x144d6b0`. offline.log has the readelf lines. Inference: the instance comes from
  an upstream crate. The harness crate `trie_dep` drops a `BranchNodeCompact`, so rustc
  instantiates that `drop_slow` upstream, and the probe then calls it through the GOT as well. Without
  `trie_dep` the same build differs only at that call (a direct `call` plus a different alignment
  `nop`). offline.log has this control.
* Default codegen units, the node release profile (`lto = "thin"`, `overflow-checks = true`,
  `strip = "symbols"`, no opt-level or codegen-units line). Builds at 3, 8 and 16 units also match.

## Reproduce

    cd research/work-items/RE-002-i3929-p01-alloy-trie-update/harness
    cargo +1.95.0 fetch
    CARGO_TARGET_DIR=$TGT RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline
    cd .. && python3 match.py --generate $TGT/release/deps --packet .
    python3 match.py --packet .
    python3 tools/register_census_delta.py research/work-items/RE-002-i3929-p01-alloy-trie-update

All numbers are in [offline.log](offline.log).
