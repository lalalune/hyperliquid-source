# RE-012 · #11361 and #3921 · InfoRequest address fields

Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `724f3d16415d4a506ae8443035b59711a1751aa5`.
Static ELF inspection and offline tests only. No captured executable ran.

## Which requests share the WebData conversion?

The [WebData evidence](../RE-012-i11361-web-data-address/) traced two
variants. The typed request and Info API readers still disagreed elsewhere
on bare hex, uppercase prefixes, extra zero padding and whitespace. The
first failure in `tests.log` for bare `clearinghouseState.user` was a
local 422 with zero charge instead of the canonical account response.

`dispatch.py` checks the table instruction sequence at `0x273ec46`,
reads the 55 names via `0x643a9e0` and follows the signed offsets at
`0x5f46ac`. It disassembles all 41 direct payload callees within their
exact FDEs and lists the 14 other arms separately. Of the direct callees,
27 call the optional or required address helper. An address-helper xref
alone cannot distinguish field names or map and sequence paths.

The checker therefore supplies each actual field as a borrowed key in
a synthetic single-entry Content map, starts at the selected variant,
and stops immediately after that field's helper returns. This keeps
sibling requirements separate. For example, `activeAssetData.coin`
and the second `maxBuilderFee` address are supplied in the Rust tests.
Only the actual map calls are claimed.

* All 28 fields reach `0x21224d0 → 0x2122e30 → 0x1fee910` for a
  string. Borrowed and owned calls at `0x1feea1a` and `0x1fee961`
  both pass kind 0, a zeroed output buffer and width 20 to
  `0x26fa2a0`. The decoder at `0x2eabce0` follows the length check.
* Only `webData2.user` and `vaultSummaries.leader` enter
  `0x200a240` and accept Unit as None. The other 26 fields send Unit
  to the type error. `maxBuilderFee.user` and `.builder` select the
  required helper at different sites, `0x1fc77ff` and `0x1fc76f6`.
* The last 28 rows of `dispatch.log` record field, call site, helper,
  then borrowed/owned pairs for prefixed, bare, spaced, uppercase-prefix,
  overpadded and bad-digit input, then false and Unit. Type, length and
  digit error markers are 1879052289, 1879052290 and 1879052291.
  All 392 observations pass. Reversing the length branch at `0x26fa317`
  in the interpreter converts each valid bare input into a length error.
  Drops, release and construction of native errors are stubbed. The
  [request-body packet](../RE-012-i3929-info-request-body/) supplies
  the typed rejection's status and text.

## Implementation and replay

`src/hl-node/src/info_request.rs` now uses the existing fixed-width
decoder for its User type. The two WebData-specific adapters are redundant
once the other 26 fields are traced. `src/info-api/src/handler.rs` checks
the same input width before skipping tab, LF, CR and space, stores only
complete pairs in the zeroed buffer and uses the request's plain-text
422 before charging. The general Address parser, lockfiles and prior
packets remain unchanged.

The new test covers every field through both APIs, distinct synthetic
fee lookups for swapped builder and user, missing and null members,
non-string input, bad width, prefix case and invalid digits. Its before
and after test-runner output is in `tests.log`. Reproduce from the root
using Python 3.12, Capstone 5.0.7 and Rust 1.95.0. The filter skips the
socket test.

```sh
p=research/work-items/RE-012-i11361-info-address
python3 -B "$p/dispatch.py" | diff -u "$p/dispatch.log" -
sha256sum -c "$p/MANIFEST.sha256"
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test info_address_115
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test web_data_address_115 --test info_request -- --skip a_refused_request_gets_the_status_and_text_of_node_115
cargo +1.95.0 test --locked --offline --manifest-path src/info-api/Cargo.toml
cargo +1.95.0 test --locked --offline --manifest-path src/node115-nonce-key-decode/Cargo.toml
```

The local WebData snapshot still returns its missing-state 500.
This evidence does not establish synchronized responses, sequence-form
requests, native JSON tokenization, byte coverage or node equivalence.
