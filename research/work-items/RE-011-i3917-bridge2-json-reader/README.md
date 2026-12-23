# RE-011 #3917: Bridge2 JSON state reader 0x1e75780

Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Neither ELF is executed.

## Result

The `harness/` of `RE-010-alt-trading-state-json-decoders` (serde_json 1.0.154, serde 1.0.229, Rust 1.95.0, ThinLTO,
jemalloc, vendored crates only), copied here unchanged except for one added profile `units12` (`codegen-units = 12`),
builds a function equal to the complete FDE `0x1e75780..0x1e7994c` (16,844 B) outside its relocation fields:
15,731 bytes are raw-equal and the 300 masked fields are checked by RE-010 `census.py` (190 direct callees as FDEs of
equal length, 27 GOT functions, 6 GOT externals, 26 constants, 23 relocated data references, 27 PLT or data
references and one jump table). `census.py --verify --rebuild` reproduces it from fresh objects.

The function is `(&mut serde_json::Deserializer<StrRead>)::deserialize_struct` for the derived `Bridge2` visitor,
with `visit_map` and `visit_seq` inlined: the JSON reader of the whole bridge state. It is registered as `bridge`,
first party, in its own shard `research/byte-windows/fp-bridge-json-u12.json`.

## Observations

- Its callers are `0x1d70fd0` (`SeqAccess::next_element`, 127 B) and the large unregistered reader `0x1d7f620`.
- The callee set is the one the `Bridge2` model of RE-010 `harness/l/src/bridge.rs` predicts: five tracker readers
  (`0x1e8ebd0`, `0x1e9b5c0`, `0x1f08a90`, `0x1f65f60`, `0x1f78e60`), three `L1Map` readers, `BridgeReserve`,
  `Duration`, two `Option<Time>` readers and the field-name visitor `0x28621f0`.
- Sizes of this reader in the same harness by codegen units, printed by `sizes.py` (`offline.log`): 1 and 2 inline the field visitor;
  3 gives 16,377 B; 4, 8, 16 and 32 give 16,997 B; 12 gives 16,844 B, equal to the target.

## Inferences

- The node did not necessarily build with 12 codegen units. The unit count decides which helpers share a unit with
  this reader and so which ones ThinLTO inlines; 12 reproduces the grouping of the node for this function.
- The census selected no other new window from this build: every other matching function was already registered
 .

## Limits

- `0x40b5b20` (16,812 B), the other `Bridge2` JSON reader (caller `0x3efb050`), is not reproduced. The RE-010
  second band (`--features second`) gives 16,941 B at 12 units, 16,423 B at 3 and 17,043 B at 4, 8, 16 and 32 (sizes.py, offline.log).

## Reproduce

    cd research/work-items/RE-011-i3917-bridge2-json-reader/harness
    CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 build --profile units12 --offline --locked -p alt_trading_json_decode_bin --target-dir ../../../../work/b2json-target
    cd ../../../..
    mkdir -p work/objs-b2json; cp work/b2json-target/units12/deps/*.rcgu.o.rcgu.o work/objs-b2json/
    python3 research/work-items/RE-010-alt-trading-state-json-decoders/census.py --packet research/work-items/RE-011-i3917-bridge2-json-reader --verify --rebuild work/objs-b2json

`--write OBJDIR` reselects windows and `--register` rewrites the shard. `offline.log` holds the runs.
