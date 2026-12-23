# RE-002 · ABCI Aqav2 h-map row Serialize 0x3c46f60 (part vendored-crates-p16)

Target Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static only: nothing from the
captured binaries is run. Issue #11389.

## Result

One window, [0x3c46f60, 0x3c4713b), 475 bytes, equal to the rebuilt post-ThinLTO function outside its 14
relocation fields (429 raw-equal bytes). The 4 data fields name the one-byte keys `s`, `r`, `i`, `a`
in #115 .rodata; the 10 code fields land on the registered rmp 0.8.14 / rmp-serde 1.3.0 helpers of the
same role (write_map_len, write_array_len, write_str, write_uint, serialize_f64, serialize_bool); see
`callees.py` output in offline.log.

## Observations

- Callers (rel32): 0x3c46f60 is called from the rmp-serde collect_seq instance 0x418c390, which is called
  by the ABCI Aqav2 h map field 0x3d30c60, which is called by the Aqav2 checkpoint token record 0x3c466b0
  (RE-009-i3923-abci-aqav2-map-fields). Rows of that map are 40 bytes.
- Field offsets read by the function: s +0x00 (u64, write_uint), r +0x08 (f64, serialize_f64), i +0x10
  (u64, write_uint), a +0x18 (bool, serialize_bool). Struct-map or array form is picked at run time
  (serializer flag +0xb), as rmp-serde 1.3.0 derived Serialize does.
- The u64 loads of s and i sit after the key write_str call in #115.

## Inferences (not proven by the bytes)

- The record is `DayHistory { s: Wd, r: f64, i: Wd, a: bool }` with `Wd` a one-u64 newtype. Both names are
  ours; RE-009 already suggested a DayHistory {u64, f64, u64, bool} row. The newtype is inferred because a
  plain u64 field makes rustc hoist the loads above write_str (480 bytes, control `bare-u64`); the real
  wrapper type is unknown, only that serialize passes through one more inlined layer.
- `#[inline(always)]` on rmp `write_f64` (the same hint RE-007-risk-settled-rmp uses for 0x4199450) keeps
  serialize_f64 out of line as in #115; without it the body is 447 bytes (control `no-f64-hint`).
- Owner: abci (derived Serialize of a node record, reached only from the ABCI checkpoint writer). Not
  vendored-crate credit, although the generated code is serde_derive + rmp-serde.

## Build

`plan.json` builds the MIT quote-token probe of
RE-009-node115-abci-rmp-l1map-quote-token-status-serialize-field (rustc 1.95.0, opt-level 3, overflow
checks, thin LTO, 16 codegen units, locked rmp-serde 1.3.0 / rmp 0.8.14) from a copy with these changes:
both `quote_token_to_status` fields become `h: L1Map<NonZeroI32, DayHistory>` (as RE-009 rebuild.py does),
the two records above are added, and rmp 0.8.14 is taken from src/node115-db/vendor (identical to the
crates.io source) with the write_f64 hint, patched in through `[patch.crates-io]` and the lockfile entry.

## Reproduce

```sh
p=research/work-items/RE-002-node115-vendored-p16-dayhistory
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-009-node115-abci-rmp-l1map-quote-token-status-serialize-field/probe/Cargo.toml
bash $p/build.sh work/dh            # prints work/dh/app/release/deps@app
python3 -B $p/census.py --verify --rebuild work/dh/app/release/deps@app
python3 -B $p/callees.py work/dh/app/release/deps@app
python3 -B $p/controls.py work/dh-controls
(cd $p && sha256sum -c MANIFEST.sha256)
```

offline.log holds the commands and outputs of one such run.
