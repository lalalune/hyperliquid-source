# RE-011 · Node #115 Ethereum RPC log serializer (0x299e070)

Component: foundation, dependency `vendored-crates` (published crate alloy-rpc-types-eth 2.1.1 over serde_json and jsonrpsee; not first-party credit). Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

One window, `0x299e070..0x299e249` (473 bytes), is reproduced by a compiled build of the unmodified published crates: same extent as the `.eh_frame` FDE and **0 differences outside relocation fields** (378 raw-equal bytes). [records.json](records.json) maps every relocation to its #115 destination. All 12 direct calls (`std::io::Write::write_all`, nine `SerializeMap::serialize_entry` instances, the JSON map `end`) reach functions whose bodies this build also reproduces; the error path loads `serde_json::Error::io` from the GOT slot `0x64e13c8`. The key constants (`address`, `topics`, `data`, `blockHash`, `blockNumber`, `blockTimestamp`, `transactionHash`, `transactionIndex`, `logIndex`, `removed`) compare equal in #115 `.rodata` up to the next symbol or relocation target of their string pool (key lengths are immediates inside the compared bytes). [offline.log](offline.log) holds the commands and outputs.

## Observations

- The part list labelled this function as an orderbook `visit_bytes`; that is wrong. It is `impl Serialize for alloy_rpc_types_eth::Log<LogData>` writing a JSON object into jsonrpsee bounded reply buffers. Its caller `<Vec<Log> as Serialize>::serialize` (`0x25bd2a0`) is registered by RE-011-i3924-eth-rpc-json-writers.
- The owner table (RE-001 owners.tsv.gz) has no owner for this function.

## Build

[harness](harness) is the RE-011-i3924-eth-rpc-json-writers crate with the same Cargo.lock (alloy-rpc-types-eth 2.1.1, serde 1.0.229, serde_json 1.0.154, jsonrpsee 0.26.1, tikv-jemallocator 0.6.0) and the same flags, rustc 1.95.0, `--target x86_64-unknown-linux-gnu`, `-C save-temps`, `CARGO_INCREMENTAL=0`, ThinLTO, `codegen-units = 6`.

`company::mix` in `src/main.rs` is a build device, not node code: a non-generic module of 100 arithmetic steps whose only purpose is the codegen-unit split. [search.py](search.py) rebuilds other settings (output in offline.log):

| units | company steps | serializer size | differences |
|---:|---:|---:|---|
| 2 | 0 | 495 | size differs |
| 3 | 0 | 473 | 299 |
| 6 | 0 | 503 | size differs |
| 11 | 0 | 461 | size differs (the RE-011 packet setting) |
| 5 | 100 | 503 | size differs |
| 6 | 100 | **473** | **0** |
| 4 | 800 | **473** | **0** |

Inference (not proved): the codegen-unit split of the crate decides this body. The node crate real partition is unknown; the company module only reproduces the arrangement in a small crate.

## Reproduction

    python3 research/work-items/RE-011-node115-eth-log-serialize/verify.py               (check committed records against #115)
    python3 research/work-items/RE-011-node115-eth-log-serialize/verify.py --rebuild     (rebuild; needs rustc 1.95.0 and the cargo registry cache)
    python3 research/work-items/RE-011-node115-eth-log-serialize/verify.py --self-test   (negative controls)
    python3 research/work-items/RE-011-node115-eth-log-serialize/search.py 3:0 6:100     (search builds, units:company steps)

The controls change one body byte, the target digest, the start, one relocation, a callee size and a callee destination, and duplicate the window; each is rejected. The target is never executed.

## Unknowns

`0x299db20` (979 B, next to this function) is not compared here. Unwind records are left to the bulk unwind comparison.
