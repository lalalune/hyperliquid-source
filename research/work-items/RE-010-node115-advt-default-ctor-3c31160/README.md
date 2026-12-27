# RE-010-node115-advt-default-ctor-3c31160

Static binary witness and clean-room `rustc 1.95.0` reconstruction for node `#115` FDE `0x3c31160..0x3c3122c` (`204 B`), the `Exchange` serde default constructor (`#[serde(default = "...")]`) for the `0xb8`-byte digest signature tracker (`advt`), called through GOT slot `0x64e27c8` from `12` deserialization sites including registered `node115-exchange-map-readers` (`0x1850600` at `0x185d28a`, `0x2fd7260` at `0x2fe434d`).

## Target Identity & Provenance

- **Binary:** `artifacts/node/115/hl-node` (`sha256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Extent:** `0x3c31160..0x3c3122c` (`204 B`, file offset `0x3c30160`)
- **Unwind metadata:** FDE index `66774`, FDE VA `0x1243e78`, `CIE 0x103d604`, `LSDA 0x2f81ac` (`28 B`: `ff9b150111a10110b30100b60108c60101be010e00007f0000000000`)
- **Target body SHA-256:** `5d7dc166ed60f6505bc4082c980ee1818f6271084fcb33afd333e6ecec0e61ef`
- **GOT & caller provenance:** `.rela.dyn` `R_X86_64_RELATIVE` slot `0x64e27c8 -> 0x3c31160`, called via `call QWORD PTR [rip+disp32]` from `12` sites (`0x185d28a`, `0x18623d2`, `0x19a1c60`, `0x1d9012d`, `0x1f2e539`, `0x2fe434d`, `0x2fe9752`, `0x32cfd70`, `0x3f0bc84`, `0x409311e`, `0x4834afa`, `0x49df220`).

## Clean-Room Reconstruction & Comparison

The zero-external-crate `rustc 1.95.0 (59807616e 2026-04-14)` workspace harness in `harness/` (`vt` and `app` with `#![forbid(unsafe_code)]`, plus a minimal `jem` `GlobalAlloc` symbol shim matching `tikv-jemallocator 0.6.0` for object-only comparison without linking; built offline with `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 16`, compiled bytes stored as plain UTF-8 hex in `body.hex`) reproduces:

- **Extent:** exact `204 / 204 B`
- **Non-relocation equality:** **`180 / 180 B` (`100.00%`)**, `non_relocation_difference_offsets = []`, `relocation_qualified = true`
- **Raw byte equality:** `181 / 204 B` (`24 B` across `6` 4-byte PC-relative relocations)
- **Relocation operand resolution (`6 / 6` exact):**
  1. `+0x28` (`R_X86_64_GOTPCREL`, `-4`): `_rjem_malloc` -> GOT `0x64df480` -> `0x6355830`
  2. `+0x4c` (`R_X86_64_PC32`, `-4`): `.rodata.cst16` -> `0x4513b0` = `000000000000e03fae47e17a14aeef3f` (`(0.5_f64, 0.99_f64)`)
  3. `+0xad` (`R_X86_64_GOTPCREL`, `-4`): `alloc::raw_vec::handle_error` -> GOT `0x64df498` -> `0x141e264`
  4. `+0xba` (`R_X86_64_PLT32`, `-4`): `core::ptr::drop_in_place<HybridMap<...>>` -> `0x36d9560` (FDE `#53521`, `0x36d9560..0x36d964c`)
  5. `+0xc2` (`R_X86_64_PLT32`, `-4`): `_Unwind_Resume` -> `0x63f0a50`
  6. `+0xc8` (`R_X86_64_GOTPCREL`, `-4`): `core::panicking::panic_in_cleanup` -> GOT `0x64df4c0` -> `0x1680cab`
- **Exception table (LSDA):** **`28 / 28 B` (`100.00%`)** byte-identical to node `#115` `.gcc_except_table` at `0x2f81ac`
- **Constant pool:** **`16 / 16 B` (`100.00%`)** byte-identical `(0.5_f64, 0.99_f64)` at `0x4513b0`
- **Cross-crate construction order:** `GenericVoteTracker::new` initializes the empty `HybridMap` (`Small(VecDeque::new())`) on `[rsp..rsp+0x20]` before allocating `"at"` (`0x7461`, `2 B`), then writes `String` (`+0x00..+0x18`), `(0.5, 0.99)` (`+0x38`), `HybridMap` (`+0x18`, `+0x28`), `Vec` (`+0x48`), `(highest_settled_height = 0, alert_duration = 0.0)` (`+0x80`), second `HybridMap` (`+0x60`), and `ForkHashState { active: false, locked: None }` (`+0x90`, leaving the trailing `0x20` `Option<[u8; 32]>` payload bytes uninitialized within the `0xb8`-byte struct).

## Honest Scope & Gates

All type, field, and function names in `harness/` are clean-room descriptive stand-ins grounded in observed binary ABI, layout (`0xb8 B`), constants (`"at"`, `0.5`, `0.99`, `0.0`), and GOT call edges from `Exchange` map readers, not recovered private identifiers. The drop callee `0x36d9560` and caller FDEs remain outside this packet. This packet registered no window itself. The registry has the function as `node115-abci-advt-default-3c31160` (component abci as a lead, R7, weak: the layout and the callers point to `HashSignatureTracker`, the body does not name the type. This packet says exchange, for the place of the callers; the holder of exchange names abci by the type). The packet is additive: no existing or pinned repository file is modified, and no captured binary is executed.

## Offline Verification

```sh
export PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-010-node115-advt-default-ctor-3c31160
cargo +1.95.0 test --offline --locked --manifest-path "$p/harness/Cargo.toml" -p vt
python3 -B "$p/verify.py" --check --controls --rebuild
python3 -B tools/run_tests.py tests --only tests/test_advt_default_ctor_3c31160_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
