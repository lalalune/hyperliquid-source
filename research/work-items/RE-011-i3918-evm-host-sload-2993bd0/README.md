# RE-011 #3918 · Node #115 `revm_interpreter::instructions::host::sload` (`0x2993bd0` & `0x2993ff0`)

Target: Linux x86-64 Node `#115` (`artifacts/node/115/hl-node`), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Matched `.eh_frame` FDE Windows (`+2,084 B`, `component: evm`)

| Window ID | ELF VA Range | Length | Raw-Equal | Relocations | Instruction Table Slot | Callee (`JournaledAccount::sload_concrete_error`) |
| --- | --- | ---: | ---: | ---: | --- | --- |
| `node115-i3918-evm-host-sload-2993bd0` | `0x2993bd0..0x2993fe2` | `1,042 B` | `1,026 / 1,042 B` (`98.46%`) | `4` (`width: 4`) | `0x64421a0` | `*0x64e6d98` -> `0x433bcf0` |
| `node115-i3918-evm-host-sload-2993ff0` | `0x2993ff0..0x2994402` | `1,042 B` | `1,026 / 1,042 B` (`98.46%`) | `4` (`width: 4`) | `0x64414b0` | `*0x64e6d90` -> `0x4e33680` |

Both windows have **0 non-relocation byte differences** under `tools/byte_progress.py`.

## Build & Controls

- Compiler: `rustc 1.95.0 (59807616e)`, `--release --offline --locked`, `opt-level=3`, `overflow-checks=true`, `lto="thin"`, `#![forbid(unsafe_code)]`, `revm-context = "=41.0.0"` (`serde`, `optional_block_gas_limit`, `optional_eip3607`, `optional_no_base_fee`), `revm-interpreter = "=41.0.0"` (`serde`), `tikv-jemallocator = "=0.6.0"`, and `sg.sh` (`-Zshare-generics=yes` on `up` + binary crate).
- `LazyLocal` (24-byte `OnceCell<Rc<RefCell<Vec<u8>>>>` + `Option<Box<str>>`) reproduces all observed `#115` `Context` field offsets (`cfg.gas_params` `+0x250`, `journaled_state` `+0x270`, `inner.journal` `+0x288`, `inner.warm_addresses` `+0x2b8`, `inner.state` `+0x338`, `inner.transaction_id` `+0x390`, `database` `+0x398`).
- Deterministic double-build: two independent `CARGO_TARGET_DIR` builds emit bit-identical `bodies.bin` (`2,084 B`).
- Source negative control (`--features control_default_local`): replacing `LazyLocal` with default 32-byte `revm_context::LocalContext` shifts `journaled_state` off `+0x270` and is rejected against both targets.
- Byte-mutation controls: 12 structural and non-relocation byte mutations (6 per window) are all rejected.
- Rust unit tests (`cargo +1.95.0 test --offline --locked --bin re11_evm_host_sload_2993bd0`): 3/3 PASS.

## Reproduce

```sh
python3 -B research/work-items/RE-011-i3918-evm-host-sload-2993bd0/verify.py
python3 -B research/work-items/RE-011-i3918-evm-host-sload-2993bd0/verify.py --rebuild
(cd research/work-items/RE-011-i3918-evm-host-sload-2993bd0 && cargo +1.95.0 test --offline --locked --bin re11_evm_host_sload_2993bd0)
python3 -B -O -m unittest -v tests/test_evm_i3918_host_sload_2993bd0_115.py
```
