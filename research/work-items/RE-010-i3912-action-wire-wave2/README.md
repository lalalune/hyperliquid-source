# RE-010-i3912-action-wire-wave2

- **Issue:** #3912 (`action-wire`)
- **Target:** Linux x86-64 Node `#115` (`SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Net-New `.eh_frame` FDE:** `node115-i3912-action-wire-recover-signed-action-signer-36ac200` (`0x36ac200..0x36ac41c`, **`540 B`**)
- **Match Quality:** **`521/540 B` (`96.48%`) raw-equal**, **`5` ELF-extracted relocations**, **`0` non-relocation diffs**, **`0` overlaps**
- **`bodies.bin` SHA-256:** `5e120b4a9170658e34efb222687be8e34c4bc5106a2431d4af99c3baa9faaf03`

## Reconstructed Semantics

Clean-room `#![forbid(unsafe_code)]` Rust reconstruction of node `#115` `action-wire` `SignedAction` wire signer recovery (`0x36ac200..0x36ac41c`):
1. Validates minimum wire length (`data.len() < 65 || data.len() - 65 <= 69` -> `Err(L1Error::SignedActionInputTooShort)` = `0x8a`).
2. Splits `(payload, sig_bytes)` via `split_signed` (`data.split_at_checked(data.len() - 65).ok_or(L1Error::SignedActionBadLength)` = `0x8b`).
3. Parses big-endian `(r, s, v)` using repo-vendored `primitive-types 0.12.2` (`U256::from_big_endian`).
4. Hashes `payload` with Keccak-256 using repo-vendored `tiny-keccak 2.0.2` (`Keccak::v256()`).
5. Recovers the 20-byte `H160` signer via external `recover_address` (`0x1536a90`, GOT `0x64e0ad8`), mapping errors to `L1Error::UnableToRecoverSigner` (`0x7e`) and returning `Ok(User(H160))` (`0x1a2`).

## ELF-Extracted Relocations

| Offset | Kind | Width | Addend | Node #115 Target | Rebuilt Symbol |
| --- | ---: | ---: | ---: | --- | --- |
| `+0x041` | `4` | `4` | `254204` | `0x38f6320` | `` |
| `+0x154` | `9` | `4` | `-4` | `0x64e0148` | `_ZN67_$LT$tiny_keccak..keccak..Keccak$u20$as$u20$tiny_keccak..Hasher$GT$6update17hed0f337c3d9a6fe7E` |
| `+0x16d` | `9` | `4` | `-4` | `0x64df508` | `memcpy` |
| `+0x17e` | `9` | `4` | `-4` | `0x64e0150` | `_ZN67_$LT$tiny_keccak..keccak..Keccak$u20$as$u20$tiny_keccak..Hasher$GT$8finalize17h270a89e3e505602aE` |
| `+0x1ac` | `9` | `4` | `-4` | `0x64e0ad8` | `_ZN3sig15recover_address17h9fe1081af99ef349E` |

## Verification

```bash
python3 -O -B research/work-items/RE-010-i3912-action-wire-wave2/verify.py --check --double-build
python3 -O -B -m unittest -v tests/test_action_wire_i3912_wave2_115.py
```
