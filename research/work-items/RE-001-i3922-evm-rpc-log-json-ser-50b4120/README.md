# RE-001 (#3922): Node #115 `evm-rpc` JSON Flattened EVM Log Serializer (`0x50b4120..0x50b423b`, `283 B`)

## Target Coordinates & Static Provenance

- **Captured binary:** `artifacts/node/115/hl-node` (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) — static ELF analysis only; never executed.
- **Address range:** `0x50b4120..0x50b423b` (`283 B`, file offset `0x50b3120`, FDE index `99347`, FDE VA `0xf4ea3c`, CIE `0xca6ed8`, `LSDA = None`).
- **Component / issues:** `evm-rpc` (`#3922`, cross-referenced with `#3917`, `#3918`, `#3929`).
- **Callers:** Exactly **2** direct `E8` call sites (`0x5084770`, `0x50847d5`) inside registered FDE `98931` (`0x5084680..0x5084937`, `node115-deps-wave-alloy-serde-5084680`); **0** `E9` tail callers; **0** `.rela.dyn` references.
- **External witnesses (`10 / 10` verified; all `5` callees registered):**
  1. `+0x03d` (`R_X86_64_PLT32`) -> `0x5083220` (`node115-dcopy-5083220`, flattened header serializer).
  2. `+0x04d` (`R_X86_64_PC32`) -> `.rodata 0x93e634` (`"topics"`, len `6`).
  3. `+0x05d` (`R_X86_64_PLT32`) -> `0x5074410` (`node115-w20-serde-json-b-5074410`, `"topics"` entry serializer).
  4. `+0x06d` (`R_X86_64_PC32`) -> `.rodata 0x45a158` (`"data"`, len `4`).
  5. `+0x07d` (`R_X86_64_PLT32`) -> `0x507a4c0` (`node115-evm-compact-block-507a4c0`, `"data"` entry serializer).
  6. `+0x0d4` (`R_X86_64_PLT32`) -> `0x5963a10` (`node115-coll-w12-5963a10`, `RawVecInner::do_reserve_and_handle` for `'{'`).
  7. `+0x0e7` (`R_X86_64_PC32`) -> `.rodata 0x91c251` (`"internal error: entered unreachable code"`, len `40`).
  8. `+0x0ee` (`R_X86_64_PC32`) -> `.data.rel.ro 0x64a1ed0` (`Location`: `/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs:678:42`).
  9. `+0x0f9` (`R_X86_64_GOTPCREL`) -> `.got 0x64df730 -> 0x1680e60` (`node115-std-1680e60`, `core::panicking::panic`).
  10. `+0x111` (`R_X86_64_PLT32`) -> `0x5963a10` (`node115-coll-w12-5963a10`, `RawVecInner::do_reserve_and_handle` for `'}'`).

## Recovered Semantics & Clean-Room Comparison

The function serializes a borrowed two-part EVM log reference (`LogRef { header, body }`, where `body` places `topics` at `+0x00` and `data` at `+0x18`) as a JSON object into a borrowed `Vec<u8>`:

1. Appends `'{'` (`0x7b`) to the serializer's `Vec<u8>` (calling `0x5963a10` on capacity exhaustion) and initializes the 16-byte `serde_json::ser::Compound::Map { ser, state: First }` (`WORD [rsp] = 0x100`, `QWORD [rsp+8] = ser`).
2. Serializes the flattened header fields via `0x5083220`, propagating any non-zero `JsonError`.
3. Serializes `"topics"` (`&body.topics`) via `0x5074410`, propagating any non-zero `JsonError`.
4. Serializes `"data"` (`&body.data`) via `0x507a4c0`.
5. Ends the compound map: panics via `unreachable!()` if the variant tag is `RawValue` (`1`), returns `Ok(())` if `state == Empty` (`0`), or appends `'}'` (`0x7d`) to the `Vec<u8>` and returns `Ok(())`.

Built with `#![forbid(unsafe_code)]`, zero external crates, and standard `rustc 1.95.0 (59807616e 2026-04-14)` (`opt-level = 3`, `lto = "thin"`, `codegen-units = 16`):

- **Exact extent:** `283 / 283 B` (`LSDA = None`)
- **Raw bytes equal:** `245 / 283 B` (`86.57%`)
- **Non-relocation bytes equal:** **`243 / 243 B` (`100.00%`)**, `relocation_qualified = true`, `non_relocation_difference_offsets = []` across all `10` four-byte relocation slots (`40` relocation bytes).

## Honest Scope & Boundaries

- All clean-room crate, type, field, and function names (`JsonSerializer`, `Compound`, `LogRef`, `LogBody`, `serialize_log_json`, etc.) are descriptive placeholders grounded in observed layouts, wire bytes (`0x7b`/`0x7d`), `.rodata` string keys (`"topics"`, `"data"`), panic witness (`z_vendor/serde_json/src/ser.rs:678:42`), and call edges — not recovered private identifiers.
- Caller FDE `0x5084680` and the five registered callees remain outside this packet.
- `registered_in_byte_windows = false`: no entry is added to `research/byte-windows.json` or `research/byte-windows/*.json`, and no existing or pinned file is modified.
