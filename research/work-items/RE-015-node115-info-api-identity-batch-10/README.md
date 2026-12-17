# RE-015 / #3921: which source produces the `/info` request handler body?

- Component: `info-api`
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim: one complete FDE, `0x2e3ed10..0x2e414d3` (10,179 B), matches outside its relocation fields.
  No progress gate is requested.

This is the body of the boxed future that serves one `/info` request. It contains the argument
extractors and the bodies of `handle_request`, `logged`, `run`, `answer` and `InfoHandler::handle`.
Batch 9 matched the destructors of those futures and left this body open.

`verify.py` also checks what relocation fields hide:

- every linked destination (185 relocations, 67 addresses) and its number of uses; rebuilt symbols and
  node addresses correspond one to one, and nine of them are destructors matched in batch 9;
- the contents of the seven jump tables (32 entries), four constants and the 55-entry weight table;
- the landing-pad table (94 call sites).

## Observed behavior

- The request is encoded to JSON before the service is called. If that fails, the reply is the error
  reply with status 500. The service is not called and no record is built.
- Two pairs of clock reads exist. The first covers encoding and goes to the request timer. The second
  covers the service only and goes to the record. Non-finite or negative times become 0.
- A flag can insert a 0.014 s wait between the two. The route passes false.
- The status is 500 exactly when the reply is the error reply, otherwise 200.
- The record keeps the encoded request, the service time, the weight and a `cached` byte that is always 0.
  This body drops it without sending it anywhere.

`src/info-api/src/request_run.rs` implements this order, with tests.

## Inferred or unresolved

- All names are inferred, except `InfoRequest` and its variants.
- Some source forms leave no instruction of their own but change the code around them. The match needs
  them, and other source may have the same effect:
  - guards on an empty list (`BLOCKED`) before the service call, in `InfoHandler::handle`, and around
    sending the record. What the node tests there is not known;
  - a captured value with an empty destructor (`Token`);
  - a calendar time that is stored and not read;
  - a boxed zero-sized type in the unit that allocates the service future, and a second caller of
    `sleep`. Both change only inlining and branch weights.
- The HTTP framework, timer, clock, service and encoder are stand-ins with the observed shapes. Only the
  body above is claimed. `0x29738e0`, the node's service body (15,481 B), is not reproduced.
- Panic locations are checked as addresses. Their file names and lines differ from the node's.

## Reproduce

Requires rustc 1.95.0 on Linux x86-64. The harness builds offline with an empty `CARGO_HOME`: every crate
comes from a tree already in this repository or from `harness/vendor/`. No captured code is executed.

```sh
(cd research/work-items/RE-015-node115-info-api-identity-batch-10 && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-015-node115-info-api-identity-batch-10/verify.py --rebuild --self-test
python3 -m unittest tests.test_info_api_identity_batch_10_115 -v
cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml request_run
```

`offline.log` holds the recorded output, including the seventeen rejected controls. `verify.py` reuses the
node reader of batch 9. The harness links MIT/Apache-2.0 crates only. `harness/vendor/`
holds the published sources of http 0.2.12, bytes 1.10.1, anyhow 1.0.104 and fnv 1.0.7, unmodified, without
their tests, benches and registry metadata.

Next question: which source produces the service body at `0x29738e0`?
