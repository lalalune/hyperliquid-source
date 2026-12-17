# RE-015 / #3921: which Rust source compiles to the two-query reply at `0x29698d0`?

- Component: `info-api`
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim: two complete FDEs match outside their relocation fields. No progress gate is requested.

| FDE | Harness function | Bytes | Other differences |
| --- | --- | ---: | ---: |
| `0x29698d0..0x2969e48` | `Outer::combined` (async body) | 1,400 | 0 |
| `0x29f21e0..0x29f226a` | destructor shared by both query futures | 138 | 0 |

`verify.py` also checks every linked relocation destination, the panic location
`info_server/src/abci_state_info_handler.rs:714:38`, both query vtables, and that rebuilt symbols
and node addresses correspond one to one.

## Observed behavior

- The body takes an id, a flag and a `&str` label. It awaits a first query with all three.
- The first reply can be absent, or present without a body. Both give no combined reply.
- The body may name a follow-up id. Only then does a second query run, with the follow-up id and
  the same flag and label. Without one, or when the second reply is empty, the detail is absent.
- The combined reply holds the optional detail and the first body's fields, unchanged.
- The detail is a 16-byte tagged word and two strings (written by `0x2f173b0`).
- The only caller is the request dispatcher `0x29738e0`, which polls this body directly.

`src/info-api/src/follow_up_query.rs` implements this control flow with tests.

## What decided the source form

- The second reply is taken apart by a match whose fallback arm drops it. `if let`, `map` and `?`
  compile to different code.
- The node calls one destructor, `0x29f2e20`, at two cleanup sites. Some sources match every byte
  outside relocations but call a separate `Option` destructor at one of them. They are rejected.
  The match needs the combined reply to be consumed outside the crate that builds it, so that the
  body's destructor is one function.
- The first reply's stamp and the follow-up id are kept across the second await although the
  compiled code never reads them. The harness names them in `let _ = (stamp, id)`. The original
  use is unknown.

## Inferred or unresolved

- Type, field and function names are inferred, as are the meanings of the flag and the stamp.
- The queries are stand-ins with the observed layouts. Their bodies are not compared.
- The harness polls the body from two functions so that it stays separate, as in the node, where
  only one caller exists.
- `0x29f2e20` is not claimed. The rebuilt destructor is 162 bytes against 167: the test on the
  optional string is compiled differently.

## Reproduce

Requires rustc 1.95.0 on Linux x86-64 and the locked crates
(`cargo +1.95.0 fetch --locked` in `harness/`). No captured code is executed.

```sh
(cd research/work-items/RE-015-node115-info-api-identity-batch-5 && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-015-node115-info-api-identity-batch-5/verify.py --rebuild --self-test
python3 -m unittest tests.test_info_api_identity_batch_5_115 -v
cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml
```

`offline.log` holds the recorded output, including the eleven rejected controls. The harness links
MIT/Apache-2.0 crates only.

Next question: which source produces the cached role lookup at `0x2969e50`?
