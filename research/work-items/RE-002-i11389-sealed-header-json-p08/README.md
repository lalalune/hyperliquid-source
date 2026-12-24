# RE-002 #11389 · sealed header JSON writer 0x2336090 (3 codegen units)

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. Credit: component `evm`, as for the caller 0x22eb100
([RE-011-node115-evm-reth115-json-22eb100](../RE-011-node115-evm-reth115-json-22eb100/)). No gate change.

## Observations (disassembly, `offline.log`, `census.json`)

- FDE 0x2336090..0x2336266 (470 bytes). The part list `vendored-crates-p08` labelled it
  "tokio-native-tls MidHandshake" (address neighbourhood). That label is wrong: the body writes a
  serde_json PrettyFormatter object `{"hash": ..., "header": ...}` into a `Vec<u8>`.
- Only direct caller: 0x22eb310, inside the registered window `node115-evm-reth115-json-22eb100`
  (the `Reth115` block wrapper, keys `header` and `body`).
- The value at +0x300 is written by 0x298c400 under the key `hash` (32-byte hex writer, 9 callers);
  the value at +0 is written by 0x22db3b0 under the key `header` (registered
  `node115-i11389-alloy-header-22db3b0`, alloy-consensus 2.1.1 `Header::serialize`).
- `census.py --write`: two fresh builds of [build.sh](build.sh) at 3 codegen units give the same
  470-byte body. Compared with the complete FDE it is relocation-qualified: 414 raw-equal bytes,
  15 masked four-byte fields, 0 unequal bytes outside them. Each relocation symbol decodes to one
  #115 destination, distinct symbols to distinct destinations, and the called symbols land on
  `serialize_key` 0x26077c0, the hash writer 0x298c400, `Header::serialize` 0x22db3b0,
  `PrettyFormatter::end_object` 0x232b070 and `do_reserve_and_handle` 0x231e050.
- Literals: keys `hash` and `header` equal; the `current_indent += 1` overflow Location equals
  (serde_json `src/ser.rs` 2022:9 under `/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json`).
  The `unreachable!()` message and its Location (ser.rs 664:42) are defined in another object of
  the build, so `census.py` checks only their destinations; reading them in #115 gives the same
  text and line (README note, not part of the census check).
- Controls in the same log: 4 codegen units inline the writer into its caller (no body),
  5 codegen units give a 754-byte body.

## Reconstruction

[harness](harness/) is a copy of the
[RE-002-node115-deps-wave-alloy-serde](../RE-002-node115-deps-wave-alloy-serde/) harness (same
vendored crates, lock and company code) with one added feature `sealed` (`src/encode.rs`, module
`sealed`): `#[derive(Serialize)] struct SealedHeader { hash: B256, header: Header }` inside a
`SealedBlock { header, body: BlockBody<TxEnvelope> }`, written once with `serde_json::to_vec_pretty`.
build.sh adds `--remap-path-prefix` for serde_json to the #115 `z_vendor` path, as RE-011 does.

## Inferences

- Source shape: a derived `Serialize` for a two-field struct, field order `hash` then `header`,
  rustc placing `header` (0x300 bytes) first. This is the shape of reth's older
  `SealedHeader<H> { hash, header }`. The binary has no reth location strings, so the owning crate
  is not proven; `SealedHeader` is a model name. The window is credited to `evm` like its caller.
- The company code of the parent harness matters: a small harness with only this type and a few
  pretty users (not logged as evidence) kept `SerializeStruct::end` out of line or inlined the hash writer.

## Unknowns

- 0x2336d60 (755 B, the next FDE on the part list, also labelled MidHandshake) is the alloy-eip7702
  `SignedAuthorization` pretty writer (keys chainId, address, nonce, yParity, r, s). This harness at
  3, 4 and 5 units gives no body of that size (exploratory search, not logged as evidence); not claimed.

## Reproduce (offline, vendored crates, cargo +1.95.0)

```
bash research/work-items/RE-002-i11389-sealed-header-json-p08/build.sh $TMPDIR/r1 3 4 5
bash research/work-items/RE-002-i11389-sealed-header-json-p08/build.sh $TMPDIR/r2 3
python3 research/work-items/RE-002-i11389-sealed-header-json-p08/census.py --write $TMPDIR/r1 $TMPDIR/r2
python3 research/work-items/RE-002-i11389-sealed-header-json-p08/census.py --control $TMPDIR/r1 5
python3 research/work-items/RE-002-i11389-sealed-header-json-p08/census.py
python3 tools/run_tests.py --only tests/test_i11389_sealed_header_json_115.py
```
