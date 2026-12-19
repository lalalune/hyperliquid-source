# RE-001 node #115: read_from_file::<LtHashes> reader 0x422e730 (foundation part 7, #3906)

Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and compilation only; nothing from the node is executed.

## Result

The complete `.eh_frame` function 0x422e730..0x422eab5 (901 bytes, 811 raw-equal before relocation) equals the post-ThinLTO
body of `model::read_from_file::<LtHashes>` built by `workspace/`. Every byte outside the 25 recorded relocation fields is
equal, and the census operand check binds each field to the corresponding #115 referent. It was unregistered at the time of the census.

## What it is

* Observation: the function has the shape of the node115-base document reader already matched for `AlertConfig` in
  `RE-012-node115-ip-config-reader` (expand, regular-file check, `.rmp` extension test, then `rmp_serde` or `serde_json` with
  `anyhow` diagnostics). Its rmp decoder 0x3332c00 is `any_inner` for `LtHashes`, its four error closures are exact copies of
  the RE-012 closures, and it moves a large result with `memcpy`.
* Observation: `callers.py` finds a single direct call site, 0x38c2749 in 0x38c2690, the EVM state loader (owner evm by
  `l1/src/evm/evm_db.rs` in the owner table).
* Inference: this is `read_from_file::<LtHashes>` instantiated for the EVM database load. The window is tagged component `evm`,
  after its only caller; the owner table lists 0x422e730 itself as abci by the weaker inventory rule.
* Unknown: the real `LtHashes` definition. `workspace/reload/src/lib.rs` uses a stand-in with three rows of
  `(u64, u64, [u8; 2048])`, as other packets read the type; only its size and decoder calls matter for this body.

## Build

`workspace/` is the RE-012 workspace with one addition: `reload::load_lt` calls `model::read_from_file::<LtHashes>`.
`build.sh` builds it with `-C save-temps`; the census reads the post-ThinLTO objects of the `reload` crate.

## Reproduction

```sh
bash research/work-items/RE-001-node115-foundation-p07-lthashes-reader/build.sh OUT
python3 research/work-items/RE-001-node115-foundation-p07-lthashes-reader/census.py --verify --rebuild OUT/release/deps
python3 research/work-items/RE-001-node115-foundation-p07-lthashes-reader/callers.py 0x422e730
python3 -m unittest tests.test_foundation_p07_lthashes_reader_115
```

`offline.log` holds two clean `--offline --locked` builds (equal object digests), the census, the registration, the
verification against the second build (the window also rejects a one-bit flip), `overlaps.py` (empty) and the caller scan.
