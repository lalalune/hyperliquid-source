# RE-012 · #11361 and #3921 · WebData user address bytes

Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `0dd61a4e8ca81a02fcb2970036019fea745c265a`. Static ELF reads and
offline Rust tests only. No captured executable ran.

The [map and null proof](../RE-012-i11361-web-data-user/) left the
address alphabet and width open. The two Rust readers disagreed. The
local Info API required a prefix and accepted uppercase `0X`. The typed
node request used a general address parser that allowed additional zero
padding and refused whitespace.

## Native path

The checker follows the WebData2 and WebData3 map visitors at
`0x1fd11d0` and `0x1fd8330` through `0x21224d0`, `0x2122e30` and
`0x1fee910`. With a borrowed or owned Serde Content string (tags 13
and 12) the respective calls at `0x1feea1a` and `0x1fee961` reach
`0x26fa2a0`. The output is a zero-initialized 20-byte buffer. Slot
`0x64e0bd0` resolves to `0x2eabce0`, the same decoder documented in
[the nonce key replay](../RE-010-node115-nonce-key-hex-target-vectors/).

* A lowercase `0x` prefix is optional. The remaining length must be
  exactly 40 bytes before the digit scan. Uppercase `0X`, 39 bytes,
  41 bytes and additional leading zeroes fail.
* The decoder skips tab, LF, CR and space. It pairs hex digits across
  those gaps and writes only complete bytes. A final unmatched digit
  leaves the remaining output zero. For example, `A\tB\nC\rD E` followed
  by 31 spaces yields `ab cd` and 18 zero bytes.
* `visitors.log` records 15 boundaries and two 128-row ASCII sweeps.
  The two result columns replace a byte between `1` and 19 repetitions
  of `23`, then before 39 spaces. The digest covers the first column
  in ASCII order with one LF after each result. The four combinations
  of request and string representation agree in all 1,084 replays.
  Three one-bit controls change prefix, width and space handling.
* The interpreter uses synthetic Content entries. Drop and release
  calls are stubbed, checking the owned string pointer and allocation
  size. Error object constructors at `0x2cf1300` and `0x2e31da0` return
  distinct length and digit markers. No native JSON tokenization,
  allocator or error formatting is modeled here.

## Rust scope and checks

Only the two WebData user fields in `src/hl-node/src/info_request.rs`
select the existing `node115_nonce_key_decode::decode_key` implementation.
`src/info-api/src/handler.rs` validates width and allowed bytes at
admission. It needs no address buffer. The shared integration test checks
both paths, decoded bytes, data refusals and weight. The two original
Cargo graphs and the locked historical packet consumers are unchanged.

From the repository root with Python 3.12 and Rust 1.95.0, run the
following checks. The hl-node request filter excludes the socket test.

```sh
p=research/work-items/RE-012-i11361-web-data-address
python3 -B "$p/addresses.py" | diff -u "$p/visitors.log" -
sha256sum -c "$p/MANIFEST.sha256"
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test web_data_address_115
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test info_request -- --skip a_refused_request_gets_the_status_and_text_of_node_115
cargo +1.95.0 test --locked --offline --manifest-path src/info-api/Cargo.toml
cargo +1.95.0 test --locked --offline --manifest-path src/node115-nonce-key-decode/Cargo.toml
```

`tests.log` retains the focused test-runner output on the base with
the new test file and after the implementation. Anonymous WebData2 and
required WebData3 retain their earlier admission behavior. The local
snapshot still responds with its missing-state 500 to decoded requests.
The synchronized response, other request fields, byte coverage and
whole-node equivalence remain outside this result.
