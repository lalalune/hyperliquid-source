# RE-002 #11389 #3929: functions of node #115 from the revm-wave7-probe-scan harness at other codegen-unit counts

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `f734e84f01`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,413 bytes, 1,349 equal without masking) equals functions that rustc 1.95.0 emits for a committed harness whose source, lock file and profile are unchanged. Only the codegen-unit count of the harness package differs. The count decides what is inlined; it is a build device here, not a claim about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x15f7d90` | 1,413 | w7_evm_alloy_revm_crypto-u2 | `<k256::arithmetic::scalar::Scalar as ecdsa::hazmat::SignPrimitive<k256::Secp256k1>>::try_sign_prehashed_r` |

Builds: `w7_evm_alloy_revm_crypto-u2` is [RE-002-node115-revm-wave7-probe-scan](../RE-002-node115-revm-wave7-probe-scan/) `harness/Cargo.toml`, target `w7_evm_alloy_revm_crypto`, 2 units.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 7 referenced symbols: 4 equal body; 3 different body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `ecdsa::hazmat::sign_prehashed::<k256::Secp256k1, k256::arithmetic::scalar::Scalar>` | `0x1550bc0` | ecdsa (0.16.9) _ZN5ecdsa6hazmat14sign_prehashed17h56cb944bd8c1b841E (RE-002-node115-ecdsa-link) | different body: 1519 bytes built, 1522 in the node |
| `<rfc6979::HmacDrbg<digest::core_api::wrapper::CoreWrapper<digest::core_api::ct_variable::C` | `0x15cb480` | rfc6979 (0.4.0) _ZN7rfc697917HmacDrbg$LT$D$GT$10fill_bytes17h29ab6ed3c0d47803E (RE-002-node115-zforks-wave4-byte-matches) | different body: 3623 bytes built, 1557 in the node |
| `<rfc6979::HmacDrbg<digest::core_api::wrapper::CoreWrapper<digest::core_api::ct_variable::C` | `0x15cbaa0` | rfc6979 (0.4.0) _ZN7rfc697917HmacDrbg$LT$D$GT$3new17h3f39d0595e864220E (RE-002-node115-zforks-wave4-byte-matches) | different body: 8433 bytes built, 6000 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`subtle/src/lib.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-revm-wave7-probe-scan/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-revm-wave7-probe-scan-units/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
