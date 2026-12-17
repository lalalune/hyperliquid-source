# RE-015 / #3921: which Rust source compiles to the cached small-vault reply at `0x2969340`?

- Component: `info-api`
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim: one complete FDE matches outside its relocation fields. No progress gate is requested.

| FDE | Harness function | Bytes | Other differences |
| --- | --- | ---: | ---: |
| `0x2969340..0x29698c1` | `small_vault_summaries` (async body) | 1,409 | 0 |

`verify.py` also checks every linked relocation destination, the five lock and query labels, both
query vtables, and that rebuilt symbols and node addresses correspond one to one. It checks these
panic locations in `info_server/src/abci_state_info_handler.rs`: 600:86 (this body), 602:46, 604:47
and 611:43 (the three lock calls) and 686:1 (the refresh query).

## Observed behavior

The body awaits `num_vaults`, then reads the cached record count under the lock. When the two
differ, it awaits `compute_small_vault_summaries` and stores the result. It then reads the clock,
subtracts two hours without going below zero, and returns the records that pass the leader or
creation-time filter.

The [cache-read packet](../RE-012-node115-vault-summaries-cache-read/README.md) established this
flow, and `src/info-api/src/response/vault_summaries.rs` already implements it with tests. This
packet adds the compiled form. It changes no behavior.

## What decided the source form

- The refresh query is a second async function written by a macro: its location is column 1 of line
  686, and its state sits inside this body.
- The lock calls pass a label, a closure and a caller location to one tracking function. They are
  direct calls that keep every argument, so the tracking functions are in another codegen unit.
  The harness sets `codegen-units = 16` to keep them apart.
- The refresh query holds a zero-sized value across its await (`Scope` in the harness). Without it
  the body compiles to 1,487 bytes: the cleanup blocks are ordered differently, and the register
  allocator then spills the refresh query's address on other paths. The value leaves no bytes of
  its own in the node.

## Inferred or unresolved

- `Scope` is inferred from block order alone. Its destructor needs more than one block before
  inlining. Dropping a `Box<()>` gives that shape; the plain no-op destructors tried do not. What
  the node holds there is unknown.
- Type, field and function names are inferred, except the five labels.
- The lock, the cache record, both queries and the filter closures are stand-ins with the observed
  call shapes. Their bodies are not compared here.
- The harness polls the body from two functions so that it stays separate, as in the node.

## Reproduce

Requires rustc 1.95.0 on Linux x86-64 and the locked crates
(`cargo +1.95.0 fetch --locked` in `harness/`). `chrono`, `num-traits` and `autocfg` come from the
vendored copies under `src/`. No captured code is executed.

```sh
(cd research/work-items/RE-015-node115-info-api-identity-batch-6 && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-015-node115-info-api-identity-batch-6/verify.py --rebuild --self-test
python3 -m unittest tests.test_info_api_identity_batch_6_115 -v
cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml vault_summaries
```

`offline.log` holds the recorded output, including the twelve rejected controls. The harness links
MIT/Apache-2.0 crates only.

Next question: which source produces the cached role lookup at `0x2969e50`?
