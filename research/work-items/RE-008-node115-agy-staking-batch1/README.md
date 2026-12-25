# RE-008 · Node #115 Staking Batch 1: Owned MessagePack Writers (`Proposal` & `StakingLink`)

- **Component**: `staking`
- **Target**: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; the target binary is never executed.
- **No gate changes**: `staking.gates.identity` remains `false`.

## Matched Functions (+2,419 B, 2 complete `.eh_frame` FDEs, 0 non-relocation diffs)

| VA range | Bytes | Role | Fixed bytes | Audited relocs | Unwind (`.eh_frame` + LSDA) |
| --- | ---: | --- | ---: | ---: | --- |
| `0x3c322c0..0x3c32753` | 1,171 | `Proposal::serialize` for owned `rmp_serde::Serializer<Vec<u8>, StructMapConfig<DefaultConfig>>` | 1,091 / 1,091 | 20 (`17 PLT32 + 3 PC32`) | `equal` |
| `0x25d9810..0x25d9cf0` | 1,248 | `StakingLink::serialize` for owned `rmp_serde::Serializer<Vec<u8>, StructMapConfig<DefaultConfig>>` | 1,180 / 1,180 | 17 (`16 PLT32 + 1 PC32`) | `equal` |
| **Total** | **2,419** | **2 open staking FDEs from `RE-001-node115-staking-binary-inventory/open.tsv`** | **2,271 / 2,271** | **37** | **2 / 2 `equal`** |

## Observations & Method

- Both functions are clean-room Rust reconstructions compiled with Linux x86-64 `rustc 1.95.0` (`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 16`) against unmodified vendored `rmp 0.8.14`, `rmp-serde 1.3.0`, and `serde 1.0.229` already in this repository (`0` `registry+` entries in `harness/Cargo.lock`, verified offline with an empty `CARGO_HOME`). No special LLVM flags and no edited library sources are used.
- `0x3c322c0` writes all 7 `Proposal` fields (`title`, `description`, `end` via `Time`, `votes` via `L1Map<Address, Vote>`, `proposer`, `quorum`, `category`) to an owned `Vec<u8>` with `rmp_serde::Serializer::new(Vec::new()).with_struct_map()`. Its 3 `.rodata` operands reach `"Time"` (`0x459f78`), `"votes"` (`0x7ba1bb`), and `"proposer"` (`0x459ad0`); its 17 `PLT32` calls reach valid node #115 `.text` FDE starts (`rmp::encode::write_str`, `send_time`, `VecDeque::iter`, `collect_seq`, `H160::serialize`, `serialize_field` for `quorum` and `category`, and `RawVecInner::reserve::do_reserve_and_handle`).
- `0x25d9810` writes all 3 `StakingLink` enum variants (`Requested { staking_user }`, `TradingUser { staking_user }`, `StakingUser { trading_user }`) to the same owned `rmp_serde` serializer. Its `.rodata` operand reaches `"Address"` (`0x5ed201`); its 16 `PLT32` calls reach `serialize_newtype_struct` (`0x226e3e0`) and 15 `RawVecInner::reserve::do_reserve_and_handle` (`0x231e050`) cold paths.
- `unlinked.bin` stores the raw compiler `.rcgu.o` bytes before linking (`2,271 / 2,271` fixed bytes equal to #115, `0` non-relocation diffs). `bodies.bin` places only the 37 audited 4-byte ELF relocation fields from #115 ("placed operands", zero non-relocation bytes modified) so both windows verify `2,419 / 2,419` bytes raw-equal.

## Limits & Remaining Gaps

- Relocation destinations in `bodies.bin` are audited against #115 `.text` FDE starts and `.rodata` string contents rather than predicted by a full-node link; `unlinked.bin` and `records.json` preserve the unlinked compiler output and every relocation field separately.
- Type/helper names (`H160`, `Address`, `Wei`, `send_addr`, `send_time`, `Uses`, `Others`) are inferred clean-room names.
- Downstream callees and the remaining open staking function (`0x3691520`) are out of scope for this packet.

## Reproduce

```sh
CARGO_HOME=/tmp/empty-cargo-home cargo +1.95.0 test --release --offline --locked \
  --manifest-path research/work-items/RE-008-node115-agy-staking-batch1/harness/Cargo.toml \
  --target-dir work/agy-staking-batch1-test
PYTHONDONTWRITEBYTECODE=1 python3 -B research/work-items/RE-008-node115-agy-staking-batch1/verify.py --rebuild --check
(cd research/work-items/RE-008-node115-agy-staking-batch1 && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_agy_staking_batch1_115 tests.test_packet_files_115 -v
```
