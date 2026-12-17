# RE-015 / #3921: which types and async bodies give the destructors of the `/info` request handler?

- Component: `info-api`
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim: ten complete FDEs match outside their relocation fields. No progress gate is requested.

| FDE | Harness item | Bytes |
| --- | --- | ---: |
| `0x26b1890..0x26b1902` | destructor of `InfoRequest`, copy used by the encoding path | 114 |
| `0x2dd6e70..0x2dd6ef7` | destructor of `delay` | 135 |
| `0x2de05e0..0x2de0726` | destructor of `run` | 326 |
| `0x2de0fd0..0x2de1093` | destructor of `logged` | 195 |
| `0x2de1540..0x2de15c7` | destructor of `handle_request` | 135 |
| `0x2dee600..0x2dee6d6` | destructor of the JSON body extractor's future | 214 |
| `0x2df63c0..0x2df64d0` | destructor of `InfoHandler::handle` | 272 |
| `0x2dfc510..0x2dfc56a` | destructor of `answer` | 90 |
| `0x2dfc630..0x2dfc6a2` | destructor of `InfoRequest`, copy used by the async bodies | 114 |
| `0x2ed5280..0x2ed52ae` | `InfoRequest::name` | 46 |

`verify.py` also checks every linked relocation destination, the shared-pointer import slots, and that
rebuilt symbols and node addresses correspond one to one. The ten rebuilt functions are part of that
map, so `run` must call the same `InfoRequest` destructor that is compared here.

## Observed behavior

- The handler is a chain of futures: `handle_request` holds `logged`, which holds `run`, which holds
  `answer`, which holds `InfoHandler::handle`. Each destructor frees only what its current state owns.
- `run` can wait in `delay` before it calls the service. The request is freed if the wait is dropped.
- Twelve request kinds own one string. `FileSnapshot` owns an optional string and a path. The other
  kinds own no heap memory. `verify.py` reads this from both jump tables.
- `InfoRequest::name` reads 55 names. Three say `Bole` where the wire name says `borrowLend`.
- The handler at `0x2e3ed10` reads a 55-entry weight table at `0x618238`: 2 for four kinds, 60 for seven
  and 20 for the rest. `verify.py` compares names and weights with the harness rows.

`src/info-api/src/request.rs` implements the names and weights with tests against the node values.

## Inferred or unresolved

- Every type and function name is inferred, except `InfoRequest` and its variants. "Weight" is a
  reading of the values; the second word stored with it is always 0 here.
- A destructor shows which fields own memory and where they lie. It does not show the statements of the
  body or the meaning of fields without a destructor.
- The harness also reproduces the destructors at `0x2ded680` (three shared handles) and `0x29e8cc0`
  (client-address extractor). Other packets already register both, so they are only call targets here.
- The bodies of these futures are inlined in `0x2e3ed10` (10,179 B). That function is not matched: the
  harness gives different code for it, and it is not claimed here.
- The HTTP framework, the timer, the caches and the service are stand-ins with the observed shapes.
  `0x2df7c40`, `0x2df7370` and the node's service body differ from them and are not claimed.

## Reproduce

Requires rustc 1.95.0 on Linux x86-64 and the locked crates
(`cargo +1.95.0 fetch --locked` in `harness/`). No captured code is executed.

```sh
(cd research/work-items/RE-015-node115-info-api-identity-batch-9 && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-015-node115-info-api-identity-batch-9/verify.py --rebuild --self-test
python3 -m unittest tests.test_info_api_identity_batch_9_115 -v
cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml request
```

`offline.log` holds the recorded output, including the thirteen rejected controls. The harness links
MIT/Apache-2.0 crates only.

Next question: which source produces the request handler at `0x2e3ed10`?
