# RE-012 · #11361 and #3921 · DEX field defaults

Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF interpretation and offline Rust tests only.

The [DEX refusal observations](../RE-015-i3921-dex-refusal-115/)
explicitly left JSON null open. The snapshot API accepted it as the main
DEX. The typed decoder in `src/hl-node/src/info_request.rs` refused it.
The focused test first reproduced status 200 for `{"type":"meta","dex":null}`
on `96c8d89a9afa3d495ad8274ce60c4555addb0be7`. Final integration used
`90b7d4b8ff2d50cb8c97222bf4e9f436474934c9` with the upstream unknown
order DEX test update. The DEX field readers were unchanged
between those bases.

## Observations

`dex.py` follows nine slots of the #115 table at `0x5f46ac`, names
their variants through the relative pointers at `0x643a9e0` and
interprets each full variant visitor with synthetic Serde Content maps.

* Omitting `dex` yields an empty string for `meta`, `clearinghouseState`,
  `openOrders`, `frontendOpenOrders`, `subAccounts`,
  `perpsAtOpenInterestCap` and `marginTable`. It takes the missing
  field path for `perpDexLimits` and `perpDexStatus`.
* A present key reaches `0x211ef80 → 0x200df20` in all nine variants.
  The tag bias at `0x200df36` and unsigned comparison at `0x200df39`
  send Unit (18) and Bool (0) to the wrong-type path. The return tag
  is `0x8000000000000036`. Empty and named strings retain their value.
  Changing one bit of the tag bias makes even an owned string fail.
* `visitors.log` records 59 cases and nine mutated cases. The member
  name is case sensitive. The five requests with a required sibling
  include it and try null on each side of it. Each success records the
  visitor's tag and the string at output offsets +16/+24. The missing
  field and type error constructors return markers 1879052288 and
  1879052289. Content and map iterator drops are stubbed.
* The [body refusal mapping](../RE-012-i3929-info-request-body/)
  links typed refusal to 422 before charging. This experiment starts
  after JSON tokenization. It does not execute a captured binary or
  establish the subsequent DEX state response.

## Rust replay

`src/info-api/src/handler.rs` uses one defaulted DEX reader for admission
and dispatch. A present member uses the required string reader.
Nullable address fields keep their separate behavior. The tests in
`src/info-api/tests/dex_refusal_115.rs` and
`src/hl-node/tests/info_dex_defaults_115.rs` distinguish missing, empty,
named, wrong-case and wrong-type members. `tests.log` records the focused
test-runner output before and after the fix.

From the repository root with Python 3.12 and Rust 1.95.0, run these checks.
The filter excludes the socket test.

```sh
p=research/work-items/RE-012-i11361-info-dex-defaults
python3 -B "$p/dex.py" | diff -u "$p/visitors.log" -
sha256sum -c "$p/MANIFEST.sha256"
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test info_dex_defaults_115
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test info_address_115 --test web_data_address_115 --test info_request -- --skip a_refused_request_gets_the_status_and_text_of_node_115
cargo +1.95.0 test --locked --offline --manifest-path src/info-api/Cargo.toml
```
