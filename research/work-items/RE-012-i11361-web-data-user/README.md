# RE-012 · #11361 and #3921 · WebData user admission

Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The check reads ELF bytes offline. No captured executable ran.

On `ba584a977203499e2d907e8a6c83bd6ffa5eede4` the local Info API
required a user for both requests. Its direct handler and its router
rejected anonymous WebData2 requests and returned custom JSON errors
for malformed addresses. The typed decoder in
`src/hl-node/src/info_request.rs` already distinguished optional and
required members. The change in `src/info-api/src/handler.rs` makes
admission and dispatch use the same field check before charging a peer
or consulting state.

## Observations

`verify.py` binds the relative jump table at `0x5f46ac` in `0x273ebc0`
to slots 1 and 2, their direct calls, and the literal struct variant
names via the corresponding formatter relocations. It uses the repository
x86 interpreter on synthetic Serde Content maps after tag extraction.
The inputs are a zero-length map and single entries with a borrowed key.
Content tags 16 and 18 model None and Unit, covering both null forms.
The experiment starts after JSON tokenization.

* WebData2 at `0x1fd11d0` takes the empty-map edge `0x1fd1390 → 0x1fd16e9`.
  It clears ECX and stores the zero option tag at output +8. A matched
  user calls `0x200a240` at `0x1fd15fe`. Tags 16 and 18 return two
  zero bytes there. Both paths return `0x8000000000000000` with no user.
  A present address has tag 1 at +8 and the 20 bytes at +9.
* WebData3 at `0x1fd8330` takes `0x1fd84ea → 0x1fd88ee` to format
  the missing field named `user`. It sends the value directly to
  `0x21224d0` at `0x1fd874c`. A present address follows
  `0x8000000000000001` at +8. Both null tags and a boolean give
  the error discriminant `0x8000000000000036`.
* The two visitors ignore a differently cased key. A short address fails
  in both. A canonical address returns bytes 00 through 13 hex. Changing
  one bit in either the key comparison or the Unit test changes the result.
* The error-to-422 and plain-text mapping follows
  [the request body evidence](../RE-012-i3929-info-request-body/).
  The checker replays the branches through error selection. It stubs
  iterator and Content drops and substitutes distinct markers for missing
  field, wrong type, wrong length and bad digit construction. Markers start
  at 1879052288. Padding and inactive payload bytes are ignored.

## Reproduction

From the repository root with the pinned artifact, Python 3.12 and Rust 1.95.0,
run these offline checks. The hl-node filter excludes its socket test.

```sh
p=research/work-items/RE-012-i11361-web-data-user
python3 -B "$p/verify.py" | diff -u "$p/visitors.log" -
python3 -B research/work-items/RE-012-i3929-info-request-body/check.py
cargo +1.95.0 test --locked --offline --manifest-path src/info-api/Cargo.toml
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test info_request -- --skip a_refused_request_gets_the_status_and_text_of_node_115
sha256sum -c "$p/MANIFEST.sha256"
```

`tests.log` includes the focused `--test web_data_user_115` test-runner
output with only the new tests on the base, then after the change.
The local snapshot still returns its explicit missing-state 500 for
admitted requests. The tests distinguish this local limit from a native
deserialization refusal and check local budget charges 20 and 60 versus
zero. No native 500, full address grammar, synchronized data response,
function ownership or byte coverage is claimed.
