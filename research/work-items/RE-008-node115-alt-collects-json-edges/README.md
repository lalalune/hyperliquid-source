# RE-008: a consensus state drop, three collects and two JSON-RPC functions

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only: neither the captured binary nor the probes are run. No gate change. Slot consensus-evm-alt.

## Result

`verify.py` builds this crate twice with rustc 1.95.0 (ThinLTO, overflow checks, empty `CARGO_HOME`). Six complete .eh_frame
FDEs, 3,054 bytes, equal the compiled bodies outside relocation fields: 2,832 bytes raw-equal, 0 non-relocation differences.
With the #115 destinations filled in, each body is the #115 FDE exactly.

| FDE | bytes | raw-equal | function | binary | codegen units |
| --- | ---: | ---: | --- | --- | ---: |
| `0x5a8da20` | 903 | 826 | `Arc::drop_slow` of a 0x730-byte consensus state | `state_drop` | 16 |
| `0x5acc6d0` | 483 | 460 | collect of (32-byte id, Arc) from a zip | `zip_collect` | 16 |
| `0x5acca00` | 625 | 589 | collect of cloned (Arc, Arc) pairs from a range | `range_collect` | 16 |
| `0x231b6f0` | 303 | 272 | in-place collect of a filter_map over 0x1b0-byte rows | `in_place_collect` | 16 |
| `0x17023b0` | 295 | 270 | JSON-RPC `ErrorObject::owned` with a `Value` as data | `json_edges` | 6 |
| `0x1700bd0` | 445 | 415 | `serde_json::from_str` of a 0x68-byte reply | `json_edges` | 4 |

The collects and `from_str` are the library's own code (std of rustc 1.95.0, vendored serde_json 1.0.154) for the types given
here. `ErrorObject::owned` is written from its observed behavior. `0x5a8da20` is a layout model: a list of field drops by offset.

## Observations (#115)

- `0x5a8da20` drops a queue that is either a ring of 0x28-byte rows with a string or a B-tree map, two lock records at 0x168 and
  0x410, a name, and a writer record with a hash map that is absent when the field at 0x138 is 1,000,000,000.
- `ErrorObject::owned` maps -32700, -32007, -32600, -32601, -32602, -32603 to classes 0, 1, 2, 3, 5, 6 and other codes to 7.
  Its jump table at 0x47e0ec equals the compiled one, entry by entry. Data that cannot be serialized becomes no data.
- The niche of `Value` in both JSON functions is that of serde_json with `preserve_order`.
- `from_str` rejects trailing characters after the reply; on that path it drops the parsed reply.

## Inference and unknowns

- Row, id and handle types are stand-ins with the observed sizes and drops. Element names and field meanings are not known.
- Class 4 of the error codes is never produced by `ErrorObject::owned`; the name `Busy` for it is a guess.
- The range's `next` (0x4e18c50) and the filter_map closure are not reconstructed. The probes replace them by large external
  call lists, which only keep them out of line as in #115.
- Small extra functions in each binary give the drop glue a second user, so that it is not inlined.
- No single codegen unit count tried (2 to 8) gives both JSON bodies. Unit counts and the inline allocator in `json_edges.rs`
  steer inlining; they are not a claim about the original crates.
- The body of the reply's `deserialize_map` is not compared. The reply type only fixes size, variants and drops.
- Callees are bound by address. Only the edges are checked here, not the callees' bodies.

Controls: a 24-byte id and exchanged error classes 3 and 4 are both rejected.

## Reproduce

    python3 -B research/work-items/RE-008-node115-alt-collects-json-edges/verify.py
    python3 -B research/work-items/RE-008-node115-alt-collects-json-edges/verify.py --self-test

Tests: `tests/test_alt_collects_json_edges_115.py`. The crate is MIT; serde, serde_json and their dependencies keep their own terms.

## Registration (2026-12-25)

`research/byte-windows/consensus-evm-alt-w2.json` registers 2 FDE(s) of this packet. The others reached main in these shards first;
this packet stays an independent rebuild of them and does not count them again:

- `0x5a8da20`, 903 bytes: `re-008-node115-consensus-shared-lock-arcs.json`
- `0x5acc6d0`, 483 bytes: `re-008-node115-consensus-row-collects.json`
- `0x17023b0`, 295 bytes: `evm-rpc-forwarder-and-limiter.json`
- `0x1700bd0`, 445 bytes: `evm-rpc-forwarder-and-limiter.json`
