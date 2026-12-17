# RE-015 / #3921: which Rust source compiles to the four name-checked request wrappers?

- Component: `info-api`
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim: four complete FDEs match outside their relocation fields. No progress gate is requested.

| FDE | Harness wrapper | Bytes | Other differences |
| --- | --- | ---: | ---: |
| `0x2968470..0x2968801` | `name_paged` | 913 | 0 |
| `0x2968810..0x2968b3a` | `name_a` | 810 | 0 |
| `0x2968b40..0x2968e6a` | `name_b` | 810 | 0 |
| `0x2968e70..0x296919a` | `name_c` | 810 | 0 |

`verify.py` also checks every linked relocation destination, the four inner future vtables, and
that rebuilt symbols and node addresses correspond one to one across all four bodies.

## Observed behavior

- Each wrapper is an async body at `info_server/src/abci_state_info_handler.rs:53:22`. All four use
  that one location record, so one macro invocation is the simplest source.
- A name longer than 100 bytes returns error tag 344. The inner future is not created.
- Otherwise the name moves into an inner request, whose boxed future is awaited. Its reply is
  returned unchanged.
- `0x2968470` also forwards a `u32`, stored next to the name inside the inner request. Its reply
  has a 128-bit tag, so both result variants are 16-byte aligned.
- Every wrapper forwards a `&str`. The leaf poll `0x29789a0` behind `0x2968810` stores it as
  `{0, pointer, length}`, the form in which `0x2969e50` passes the lock labels
  `user_role_cache_peek` and `user_role_cache_update`.
  An earlier version of this packet called it "an integer, then a pointer"; that was wrong.

`src/info-api/src/named_request.rs` implements the check and forwarding order with boundary tests.

## What decided the source form

- The label is read from the captured argument after the name check. Rebinding it first
  (`let label = label`) loads it on entry and changes the code.
- The two halves must differ in type, as in a `&str`. Two integers are joined by LLVM's SLP pass,
  which moves the load after the `self` store.
- A third drop flag (`+0x43`, `+0x47` in the paged form) is set and cleared without any data move.
  A generic zero-sized argument, rebound like the name, produces it.

## Inferred or unresolved

- Type, field and method names are inferred. The meaning of the generic argument is unknown,
  as is the meaning of the `u32` (called `page` in the harness).
- The inner methods, error type and reply types are stand-ins with the observed layout. Their
  bodies are not compared.

## Reproduce

Requires rustc 1.95.0 on Linux x86-64 and the locked crates
(`cargo +1.95.0 fetch --locked` in `harness/`). No captured code is executed.

```sh
(cd research/work-items/RE-015-node115-info-api-identity-batch-4 && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-015-node115-info-api-identity-batch-4/verify.py --rebuild --self-test
python3 -m unittest tests.test_info_api_identity_batch_4_115 -v
cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml
```

`offline.log` holds the recorded output, including the eleven rejected controls. The harness links
MIT/Apache-2.0 crates only.

The two-query body `0x29698d0` follows in `RE-015-node115-info-api-identity-batch-5`.
