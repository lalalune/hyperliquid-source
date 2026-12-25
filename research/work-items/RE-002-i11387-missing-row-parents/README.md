# RE-002 #11387: which parents bring the 95 crates of node #115 that the hl-node lock lacks?

- Component ID: `RE-002` (public dependency lock, issue #11387).
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: Locations, calls and manifests are observations. A parent is an inference from them.
- Scope included: the 37 table rows that `RE-002-i11387-lock-feature-join` lists without a parent (`needed_by` empty).
- Scope excluded: the lock itself, features, crates without a panic Location.

## Result 1: all 95 absent rows must be in the lock

Each row's `z_vendor` directory is named by a Location that at least one function of #115 loads (`without_function` is empty). So the
sorting asked for in the previous round has one answer for these rows: none "cannot be linked". `src/hl-node/Cargo.lock`
lacks them because the code that uses them is not reconstructed or not wired in. What was open is who brings them.

## Result 2: the 37 rows without a parent (`rows.json`)

| Verdict | Rows | Crates |
| --- | ---: | --- |
| `known_crate` | 10 | alloy-consensus, alloy-eips, alloy-sol-types (alloy-evm); nybbles (alloy-trie); icu_normalizer (idna_adapter); icu_collections (icu_normalizer); curve25519-dalek-ng, sha2 0.9.9 (ed25519-consensus); hashbrown 0.16.1 (lru); socket2 0.5.7 (hyper 0.14.29) |
| `private_fork` | 6 | ark-bn254, aurora-engine-modexp, blst, ripemd, secp256k1 0.31 (revm-precompile fork); socket2 0.4.10 (hyper-fork) |
| `first_party_code` | 9 | alloy-rpc-types-eth, jsonrpsee-core, jsonrpsee-types (`evm_rpc`); axum (`evm_rpc`, `info_server`); alloy-trie (`l1`); clap (`node`); log4rs (`base`); lz4_flex (`base`, `net_utils`, `node`); url (`base`, `evm_rpc`, `node`) |
| `optional_only` | 2 | keccak-asm (alloy-primitives `asm-keccak`), primitive-types (ruint) |
| `open` | 10 | alloy-evm, axum-extra, base64 0.20.0, blake3, bs58, ethers-core, lru, revm-inspector, secp256k1 0.30.0, sysinfo |

- `known_crate` and `private_fork`: the parent's manifest always asks for the crate, or can ask for it and one function holds
  Locations of both.
- `first_party_code`: no such parent, and a function with a Location of that first-party crate also holds a Location of the
  row's crate, or calls or loads a function that does. These nine are the candidates for direct dependencies of the first-party manifests.
  This is not proof: code of a dependency is often inlined past its parent. Of the 58 rows with a known parent, 17 show first-party code too.
- For `open` rows the function owner table (`RE-001-node115-function-owners`) and the callers of callers give leads only, not checked by
  `parents.py`. secp256k1 0.30: `0x171f7e0`, `0x171fb30` and `0x1720370` reach it through `0x1436380` and `0x1756b90`, and one of the
  three holds Locations of alloy-consensus and the reth-rpc-eth-types fork. The cached alloy-consensus 2.1.1 has secp256k1 `0.30` as an
  optional dependency (#115 has 2.3.0, not cached). base64 0.20 is reached from `evm_rpc` code, ethers-core from action-wire and
  bridge functions, lru from info-api, revm-inspector from evm, blake3 from abci.

## Result 3: one new parent and tighter releases

- `ed25519-consensus` 2.1.0 has no row in the version table because it has no panic Location. Its code is matched
  (`RE-009-node115-ed25519-consensus-verify`), and its manifest needs curve25519-dalek-ng `4.1` and sha2 `0.9`. That narrows
  curve25519-dalek-ng from 3.0.2-4.1.1 to **4.1.0 or 4.1.1**, one compatible range. The lock of the node must list ed25519-consensus.
- If the private revm-precompile fork kept the manifest of public 41.0.0, it needs k256 `0.13.4`, ripemd `0.1.3`, sha2 `0.10.9` and
  secp256k1 `0.31.1`. Each is the highest release that the table allows. The fork's manifest is not in the binary, so the table is not changed.
- hyper 0.14.29 accepts socket2 0.4.7 to 0.5.x, and hyper-fork (base 0.14.16) needs `0.4`. The binary holds each release only in
  the code of one of them, as `RE-002-node115-socket2-version-callers` found. A lock written by cargo can
  unify both on 0.4.10, so 0.5.7 must be pinned for hyper.

## Method

`parents.py` reads the Location records from `.rela.dyn` and `.data.rel.ro`, decodes every `.eh_frame` function and collects its Location
references, direct calls, jumps and `lea` of function starts. `manifests.json` has the dependency tables of seven cached packages; their
SHA-256 values equal the checksums in lock files of this repository. Nothing was downloaded. alloy-evm is read from 0.37.1 and lru from
0.16.3; the other candidate releases of these rows are not cached.

## Reproduce

```
python3 -B research/work-items/RE-002-i11387-missing-row-parents/parents.py --check   # about a minute, capstone 5
python3 -m unittest tests.test_i11387_missing_row_parents
```

Controls: without the ed25519-consensus manifest exactly its two rows change. With `hyper-fork` renamed in the paths of the binary, the
parent seen for socket2 0.4.10 changes with it.

## Limitations

- A parent without a Location and without a matched function stays unseen; ed25519-consensus was such a case.
- Calls through vtables or other pointers in data are not followed.
- The manifests of the two forks are those of their public bases.

Next step: find the parents of the ten `open` rows, starting with the alloy-consensus `secp256k1` feature.
