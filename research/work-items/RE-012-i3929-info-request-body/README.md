# What node #115 accepts as a `POST /info`, and how it refuses the rest

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reading only. The target was not run.

## Observed in the target

The `/info` handler (`0x2e3ed10`) reads its request in `0x2e45a40` and turns a
failure into a reply in `0x2f07400`.

| Case | Status | Text |
|---|---|---|
| JSON that is not a request | 422 (`0x2f07444`) | ``Failed to deserialize the JSON body into the target type`` |
| Not JSON | 400 (`0x2f07461`) | ``Failed to parse the request body as JSON`` |
| Another content type, or none | 415 (`0x2f0744a`) | ``Expected request with `Content-Type: application/json` `` |
| Body could not be read | 400 or 413 (`0x2f07450`) | not followed |

- The reply is this text alone, as `text/plain; charset=utf-8` (`0x146aff7`). The
  detail of the error is not in it.
- The content type is tested first (`0x2e45a9f`), so a wrong one hides a bad body.
  It must be `application` with `json` as subtype or suffix (`0x1465500`).
- A deserializer error with code 0, which is a message from serde, is the 422 case
  (`0x2e45e5d`). Other codes are the 400 case.
- After a request was read, the buffers are freed without a look at the rest of the
  body (`0x2e45d58`), so text after the JSON value is ignored.
- `0x273ebc0` reads an enum tagged by `type`, through the jump table at `0x5f46ac`.
  The deserializer of each type raises "missing field" once for each member it
  needs. `check.py` lists these 42 references. The members that can be absent are
  `user` of `webData2`, `leader` of `vaultSummaries`, `dex` except in
  `perpDexLimits` and `perpDexStatus`, `includeDebugDetails`,
  `ignorePortfolioMargin`, `only_use_db`, and `coin` and `includeL4Details` of the
  nested `l4Snapshots`.

The type names and value types are from
[`RE-005-info-request-value-115`](../RE-005-info-request-value-115/).

## In `hl-node`

`src/hl-node/src/info_request.rs` has the request enum and the three refusals, and
`http_server.rs` sends them. Before, every bad body was a local JSON error with
status 400 or 500, and a content type was not needed.

A request that is read but cannot be answered from the state of this engine is
still a local 500.

## Not established

- Which address texts #115 accepts. `hl-node` uses `parse_address20`.
- The order of header lines when there are several content types, and which malformed
  parameters make #115 refuse one. `hl-node` uses the first, and ignores parameters.
- The text and limit of the 413 case. `hl-node` keeps its own.
- The other headers of the reply.

## Checks

```
python3 research/work-items/RE-012-i3929-info-request-body/check.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test info_request
```

`offline.log` has their output, and nine deliberate faults in the source that each
fail a test.
