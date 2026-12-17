# RE-009 · ABCI generic state writer: five copies and three closures matched

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `abci` stays incomplete. This packet registers 4,262 new bytes. It changes no gate.

## Observations (committed output: offline.log, compiled.json)

- Ten FDE bodies of 740 B (0x2e4) are one generic routine, already described by `tools/state_export_route115.py`: `0x26a4e10`, `0x26a55a0`, `0x422ed40`, `0x422f030`, `0x50dd6e0`, `0x50dd9d0`, `0x50de010`, `0x50deb30`, `0x50dee20`, `0x50df110`.
- The probe in `probe/` (crate `fu` holds the generic, crate `app` instantiates it) compiled with rustc 1.95.0, thin LTO, 16 codegen units gives a 740 B `fu::write_value` that is relocation-qualified against all ten copies: 672 of 672 non-relocation bytes equal, 68 relocation bytes. A census over every FDE of 740 B finds exactly these ten.
- Each copy binds the same shared destinations: std `Components::next_back` `0x5cab560`, the parent-directory check `0x15020f0` and the file writer `0x15024a0` through GOT slots, the `eq_ignore_ascii_case` body `0x159fca0`, jemalloc malloc `0x6355830` and sdallocx `0x635de30`, `raw_vec::handle_error` `0x141e264`, `_Unwind_Resume` `0x63f0a50`, plus `.rodata` bytes `rmp` and the two-space JSON indent. Only the two `T::serialize` targets differ per copy (ten distinct pairs).
- The same build with one codegen unit gives the two `map_err` closures that format `savep {path}: {e}` through `anyhow::__private::format_err`: the rmp one (182 B) matches `0x50df400` and `0x26a6bc0`, the JSON one (198 B) matches `0x50df4c0` and `0x26a6af0`. With 16 units thin LTO specialises `format_err` on its single template and the closures come out 7 B shorter; a second `anyhow!` call in the same module (`app::other`) keeps the template argument, as in the node.
- The closures used by `0x422ed40` and `0x422f030` (`0x422f670`, 197 B, and `0x422f740`, 185 B) do not match; they are recorded under `unmatched_closures`.
- Three negative controls, each a one-line change in `fu/src/lib.rs`, produce no relocation-qualified body: a case-sensitive `e == "rmp"` (726 B), `rmp_serde::to_vec` instead of `to_vec_named` (740 B, differs in the serializer config bytes), and `ensure_parent` before serialisation (788 B).
- Callers, read from the binary: `0x422ed40` is called at `0x2ae4f3f` and `0x2cdf03b`, both with Location `l1/src/abci/state.rs:113:9`; `0x50dd9d0` and `0x50deb30` are called from registered abci windows `0x4e4a960` and `0x4e4ac70`, which both load Location `l1/src/abci/state.rs:151:17`; `0x50de010` is called at `0x5942b6f` inside registered abci window `0x5942b40` (Location from a register) and at `0x5a396ef` in node window `0x5a39630` with `node/src/node.rs:914:42`. Other copies: `0x422f030` from `l1/src/evm/hash.rs:68:27`, `0x50dee20` from `node/src/visor_time_lock.rs:101:51`, Four copies get the Location from an enclosing track_caller wrapper; `record.py` reads it one level up: `0x26a55a0` through wrapper `0x2c7d760` (it compares its name argument with `abci_state`), called with name `visor_abci_state` and Location `l1/src/abci/engine.rs:316:46`; `0x26a4e10` through `0x2c7e4d0` from `node/src/node.rs:303:96`; `0x50dd6e0` through `0x57d1dc0` from `node/src/consensus/heartbeat_tracker.rs:59:39`; `0x50df110` through `0x57d2200` from `node/src/gossip_config.rs:113:93`. The wrapper `0x5942b40` of `0x50de010` is called from both `node/src/node.rs:659:50` and `l1/src/abci/engine.rs:316:46`.

## Registered here (abci shard `research/byte-windows/fp-abci.json`)

| window | bytes |
|---|---|
| `0x26a55a0` writer copy | 740 |
| `0x26a6af0` JSON map_err closure | 198 |
| `0x26a6bc0` rmp map_err closure | 182 |
| `0x422ed40` writer copy | 740 |
| `0x50dd9d0` writer copy | 740 |
| `0x50de010` writer copy | 740 |
| `0x50deb30` writer copy | 740 |
| `0x50df400` rmp map_err closure | 182 |

`0x50df4c0` matches too but is already registered (`node115-upper-twin-50df4c0`, transport) and is not credited here. The other five writer copies (`0x26a4e10`, `0x422f030`, `0x50dd6e0`, `0x50dee20`, `0x50df110`) qualify with the same body but are left for the lanes that own their callers. The JSON closure census also hits `0x26a41c0` and `0x50dd610`, which no writer copy calls; they are not claimed.

## Inferences

- The node source is a track_caller generic in a utility crate: the caller Location arrives in `rcx` and is passed unchanged as the fifth argument of the file writer `0x15024a0`.
- The probe stand-ins for `ensure_parent` and `write_bytes` only fix call shapes; their bodies are not claimed. `T` is an opaque `Serialize` type whose method is never inlined, so each serializer call stays an external call as in the node.

## Unknowns

- The real names of the helper crate, of `ensure_parent` and `write_bytes`, and of the ten value types.
- Why the closures behind `0x422ed40` and `0x422f030` are 1 B and 3 B longer than the probe closures.

## Reproduce

`python3 research/work-items/RE-009-node115-abci-state-writer-copies/record.py --out <scratch dir>` first runs `cargo fetch --locked` (the only step that needs crates.io access, pinned by the committed Cargo.lock), then builds the probe twice with `cargo build --locked --offline` plus three controls, and checks that the committed `bodies.bin` and `compiled.json` are reproduced. `tests/test_abci_state_writer_copies_115.py` checks the committed bodies against the ELF without compiling. The registry entries point at `compiled.json` records by index and at byte ranges of `bodies.bin`.
