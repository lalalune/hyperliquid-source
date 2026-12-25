# RE-012 · Which rejection should the Info API return for a bad body?

Component `info-api` (#3921), Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and static reference revision `55e46269b3fd260f86145a83e6ce5bcf44bfb363`.

## Observation

The [request-body packet](../RE-012-i3929-info-request-body/README.md)
follows the reader at VA 0x2e45a40 through the reply at 0x2f07400.
I rechecked its 64 anchors against the pinned file, including one independent
byte mutation per anchor. The rejection jump table at 0x643510 selects
`66 bd a6 01` at 0x2f07444 (422 for data) and `66 bd 90 01` at
0x2f07461 (400 for syntax). The references at 0x14651bb and 0x146519b
select fixed 56- and 40-byte messages respectively. The success path at
0x2e45d58 consumes the decoded value without another end-of-input check.
Addresses are virtual. For these code sites subtract 0x1000 for file offsets.

## Rust comparison

The strict standalone parser reports both a repeated tag and malformed
JSON as syntax errors. The old server turned either diagnostic into a
422 JSON object and the router rejected a valid first value followed by text.
The HTTP reader now keeps the normal parser on the success path. On error
it uses the existing value scanner to distinguish a malformed value from
a complete value with the wrong shape. If a suffix is present, only the
first value reaches validation, charging and dispatch.

The offline [test](../../../src/info-api/tests/handler_and_variants.rs)
checks both rejection texts, a duplicate tag, malformed nested data,
line and column reporting for local callers, and a second object after a
valid `meta`. Rejected requests use zero weight. The valid request uses all
20 units and the next receives 429. No socket or captured binary was used.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.12.3, GNU
objdump 2.42, Rust and Cargo 1.95.0. The unchanged info-api Cargo.lock
has SHA-256 `73f1a76806fe08f045fc0e8159ad157420b582410ead18823cd5e626b25491e5`.

```sh
python3 research/work-items/RE-012-i3929-info-request-body/check.py
objdump -M intel -d --start-address=0x2f07444 --stop-address=0x2f07465 artifacts/node/115/hl-node
cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml --test handler_and_variants
cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml -j 3
python3 -m unittest discover -s tests -p 'test_info_api_crate_115.py'
```

For the control, copy only the changed test file onto the base revision
and run the same handler test. Three of 14 failed there. All 14 pass on
the change, as do all 207 crate tests and five target checks. See
[offline output](offline.log) for the failures and results.

This is a behavioral comparison of the in-memory server. Header handling,
transport errors and exact precedence on inputs with multiple independent
faults remain outside this check. No machine-code comparison, relocation
mask, identity credit or gate change is claimed. A follow-up should check which
error #115 chooses when a duplicate tag precedes broken JSON.
