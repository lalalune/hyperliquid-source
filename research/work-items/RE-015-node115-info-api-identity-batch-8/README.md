# RE-015 / #3921: which Rust source compiles to the periodic outcome-metadata task at `0x2a6a7e0`?

- Component: `info-api`
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim: one complete FDE matches outside its relocation fields. No progress gate is requested.

| FDE | Harness function | Bytes | Other differences |
| --- | --- | ---: | ---: |
| `0x2a6a7e0..0x2a6ab14` | `refresh` (async body) | 820 | 0 |

`verify.py` also checks every linked relocation destination, the node's five-entry state table at
`0x603110`, four destructor import slots, and that rebuilt symbols and node addresses correspond one to
one. It checks two panic locations in `info_server/src/abci_state_info_handler.rs`: 835:13 (this body)
and 838:41 (the lock call).

## Observed behavior

The task waits 10 seconds, computes the outcome metadata, replaces the shared copy under its lock, and
repeats. It waits before the first computation. It has no exit and no error path.

The [refresh-loop packet](../RE-015-node115-info-api-meta-refresh-loop/README.md) established this
behavior and the layout. Its rebuild differed in the position of one block, which it left unresolved.

## What decided it: edition 2024

The crate that holds this body must be compiled with Rust edition 2024. With edition 2021 the same
source gives 819 bytes: the cleanup pad of the metadata query follows the poll block, so the
re-arm code falls into the poll. With edition 2024 the pad comes first and the node's layout results.
The edition of the other two harness crates is 2021; they hold only stand-ins.

Each row changes one thing in the harness.

| Change | Bytes |
| --- | ---: |
| none | 820 |
| edition 2021 | 819 |
| `Arc::new` inside `set`, or `.into()` / `Arc::from` at the call | 823 |
| value bound to a local before `Arc::new` | 811 |
| both handles moved into one struct | 804 |
| loop with a reachable exit | 833 |

## Inferred or unresolved

- Binding the receiver first, binding the delay, and an extra block around the statement or the query
  also gave the target bytes, so the original wording is open.
- Edition 2024 is shown for this body only. Earlier batches matched with edition 2021; they were not
  rebuilt with 2024.
- Type and function names are inferred, except `outcome_meta_compute`.
- The lock, the caches, the metadata rows, the query and the timer are stand-ins with the observed call
  shapes. Their bodies are not compared.
- The harness polls the query and the timer from a second function each, so that they stay separate, as
  in the node.

`src/info-api/src/outcome_refresh.rs` implements the loop with tests for its order and for readers that
hold an old copy.

## Reproduce

Requires rustc 1.95.0 on Linux x86-64 and the locked crates
(`cargo +1.95.0 fetch --locked` in `harness/`). No captured code is executed.

```sh
(cd research/work-items/RE-015-node115-info-api-identity-batch-8 && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-015-node115-info-api-identity-batch-8/verify.py --rebuild --self-test
python3 -m unittest tests.test_info_api_identity_batch_8_115 -v
cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml outcome_refresh
```

`offline.log` holds the recorded output, including the twelve rejected controls. The harness links
MIT/Apache-2.0 crates only.

Next question: which source produces the request router at `0x2e3ed10`?
