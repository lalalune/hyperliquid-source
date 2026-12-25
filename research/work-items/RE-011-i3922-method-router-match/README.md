# RE-011 · #3922 · Method router constructor 0x2e375a0

- Component ID: `evm-rpc`
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source: independently written MIT Rust over unmodified cached crates, mainly jsonrpsee 0.26.1 and axum 0.6.20
  (both MIT).
- Claim status: partial identity evidence. One function becomes a relocation-qualified window. No gate
  changes, and `identity` stays false.
- Included: the constructor. Excluded: its callees and the request handler, which the harness models.

## Result

`0x2e375a0..0x2e3863e` builds the HTTP route that serves the EVM JSON-RPC methods. Its panic Locations name
`evm_rpc/src/method_router.rs`.

| Compared | Result |
| --- | --- |
| Body | 4,254 B in both; 3,832 raw equal; every difference is inside 106 four-byte relocation fields |
| Relocation targets | 50 symbols, one destination each, checked against named callees, `.got` slots or data |
| Data operands | 3 strings and 7 objects (vtables, a static, the empty map, a library Location) equal outside pointers |
| Exception table `0x289374` | 280 B equal |
| Call frame program | equal |
| Panic Locations `0x6452dc0`, `0x6452dd8`, `0x6452df0`, `0x6452e08` | different by construction: the node has lines 58:33, 68:55, 70:56, 73:43 |

The direct callers checked here are `0x2aed56e` and `0x2cb8b8e`.

## Observations

- Arguments: result in `rdi`, chain byte in `esi`, shared store in `rdx`, optional method map in `rcx` and `r8`,
  pointer to a 0x78-byte configuration in `r9`.
- Order: limiter constructor `0x175ceb0`, then a 0x2d8-byte value from `0x2502450` behind an `Arc`.
- The eth context is 0x3f0 bytes: configuration +0, limiter +0x78, store +0x3d8, shared value +0x3e0, chain
  +0x3e8. `0x2a05f60` turns it into the first module.
- `net_version`, `web3_clientVersion` and the optional caller-supplied methods are merged in that order. Each merge
  is unwrapped, so a name that is already registered panics.
- A static at `0x64f01c0` is forced and its value is not read here.
- The handler owns the shared value, a one-byte flag that starts false, and the merged methods. It is installed with
  `on_endpoint` (`0x2d4adf0`) on an empty axum route. The harness gets the same call from `routing::post`; `get`
  does not match.

## Inferences

These source choices gave the match. They do not prove the original text.

- The eth context is a named local. Its stack slot is shared with nothing that is live later. A temporary
  does not match.
- An outer function builds the limiter and calls an inner one that was inlined. The order in which arguments are
  freed after a failed limiter or lock constructor shows two sets of parameters.
- Releasing the limiter can unwind. The node calls through a table at `0x2dff958`; the model holds a trait object.
- `Methods::merge` is inlined three times and `on_endpoint` has no filter argument. Both follow from how rustc groups
  modules into codegen units. The harness gets the grouping from a trait implemented for `Methods`, four units and
  filler code (`ballast!`, `maps!`). None of those is claimed for the node.

## Unknowns and limits

Type, field and helper names are not in the binary. The meaning of the flag, the static and the 0x2d8-byte
value is not settled here. Callee bodies are not compared: the limiter, the lock and all eth method bodies are models
with the right size and signature only. Pointers inside the seven objects are recorded in `data_pointers`,
not matched to compiled functions. The harness resolves rustc-hash 2.1.5, while the node links 2.0.0 and 2.1.0;
other dependency versions are the ones cached here, not versions read from the node. Linked placement is not compared.

## Controls

[variants.py](variants.py) builds ten wrong sources. All are rejected; [offline.log](offline.log) has each reason. It
also corrupts the opcode, a relocation, a symbol, two swapped callees, a method name, a vtable, the static, the
exception table and the call frame program.
Three harness tests check that all 28 built-in names are taken, that another name or no module is accepted, and that
only POST is routed. Only the harness runs. The node is never executed.

## Reproduce

Python 3 with pyelftools, rustc 1.95.0 (59807616e), offline registry. Versions and checksums are in
[Cargo.lock](harness/Cargo.lock).

```sh
p=research/work-items/RE-011-i3922-method-router-match
(cd "$p/harness" && cargo +1.95.0 test --offline --locked)
python3 -B "$p/verify.py" --rebuild
python3 -B "$p/variants.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Results are kept in [records.json](records.json) and [offline.log](offline.log).
