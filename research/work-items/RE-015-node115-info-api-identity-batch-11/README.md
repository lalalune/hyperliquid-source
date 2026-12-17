# RE-015 / #3921: which source produces the `/info` service body?

- Component: `info-api`
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim: one complete FDE, `0x29738e0..0x2977559` (15,481 B), matches outside its relocation fields.
  No progress gate is requested.

This is the body of the boxed future that answers one parsed `/info` request: a match over the 55 request
kinds. Batch 10 matched the handler that awaits it and left this body open.

`verify.py` also checks what relocation fields hide:

- every linked destination (244 relocations, 91 addresses) and its number of uses; rebuilt symbols and
  node addresses correspond one to one;
- the size and alignment in the 48 vtables of the boxed query futures;
- 111 jump-table entries (resume states and request kinds) and five constants;
- the landing-pad table (166 call sites).

## Observed behavior

- `fileSnapshot` writes its file only when the request's address is exactly `127.0.0.1` or `::1`. Any other
  address is logged as "not writing snapshot to file because request was not from localhost: {ip}". Both
  cases send the same reply.
- An output path over 100 bytes gives error tag 344. It is checked only when the file would be written.
- `outcomeMeta` is one tracked lock read labelled `outcome_meta_read`.
- `vaultSummaries`, the two deploy auctions, `userRole` and `settledOutcome` are polled in place. The other
  queries run through 48 boxed futures.
- A `settledQuestion` record that holds no question is reported as no record.

`src/info-api/src/service.rs` implements the first, second and last rule, with tests. `router.rs` accepted
all of `127.0.0.0/8`; it now uses the same two addresses.

Known gap: `src/info-api/src/handler.rs` and `src/hl-node/src/http_server.rs` still answer a `fileSnapshot`
from another host with status 403. The node does not. The encoded form of its reply is not established, so
this batch records the difference and does not replace the 403.

## What decided the source

These forms are needed for the match. Other source may have the same effect.

- The log name is used from the capture and never rebound. The other arguments move into the body.
- Each arm yields a response that is bound once and wrapped in `Ok` once. Errors return early through an
  explicit match and `.into()`; `?` gives different code.
- The snapshot query is built after its three parts have moved.
- `activeAssetData` joins its two possible errors in one local result and converts them once.
- The settled question's reply is bound first, then filtered.
- Queries that take a name check it in an outer function and box an inner future.
- A reference to the service is kept in the future's state (`_this`). Its original use is not known.

## Inferred or unresolved

- Type, field and function names are inferred, except `InfoRequest`, its variants and the log texts.
- The queries, the role cache's storage and the lock are stand-ins with the observed sizes, alignments and
  shapes. Their bodies are not compared here.
- Panic locations are checked as addresses. Their file names and lines differ from the node's.

## Reproduce

Requires rustc 1.95.0 on Linux x86-64. The harness builds offline with an empty `CARGO_HOME`: every crate
comes from a tree already in this repository. No captured code is executed.

```sh
(cd research/work-items/RE-015-node115-info-api-identity-batch-11 && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-015-node115-info-api-identity-batch-11/verify.py --rebuild --self-test
python3 -m unittest tests.test_info_api_identity_batch_11_115 -v
cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml service
```

`offline.log` holds the recorded output, including the eighteen rejected controls. `verify.py` reuses the
node reader of batch 10. The harness links MIT/Apache-2.0 crates only.
