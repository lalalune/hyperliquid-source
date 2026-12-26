# RE-002 #11387: which parents bring the 82 crates of node #115 that the hl-node lock lacks?

- Component ID: `RE-002` (public dependency lock, issue #11387).
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: Locations, calls and manifests are observations. A parent is an inference from them.
- Scope included: the table rows that `RE-002-i11387-lock-feature-join` lists without a parent (`needed_by` empty).
- Scope excluded: the lock itself, features, crates without a panic Location.

## Result 1: all 82 absent rows must be in the lock

Each row's `z_vendor` directory is named by a Location that at least one function of #115 loads (`without_function` is empty). So the
sorting asked for in the previous round has one answer for these rows: none "cannot be linked". `src/hl-node/Cargo.lock`
lacks them because the code that uses them is not reconstructed or not wired in. What was open is who brings them.

## Result 2: the rows without a certain parent (`rows.json`)

The original 37 rows fell to 28 when the join identified nine more parents.
Since [the 95-row snapshot](https://github.com/lalalune/hyperliquid-source/commit/81f3103acda8b8997bf44351fd51affd063dd52e),
13 rows left the absent set. Twelve had known parents. The remaining one,
`base64-0.20.0`, was previously classified as `first_party_via` and is now
locked at 0.20.0. It no longer belongs in this table.

Of the 82 absent rows in the [updated join](../RE-002-i11387-lock-feature-join/join.json),
55 have a parent in the join. Fifteen of those also have first-party code
among their functions or callers. The other 27 rows retain their prior
evidence and verdicts below.

| Verdict | Rows | Crates |
| --- | ---: | --- |
| `known_crate` | 6 | curve25519-dalek-ng, sha2 0.9.9 (ed25519-consensus); hashbrown 0.16.1 (lru); socket2 0.5.7 (hyper 0.14.29); **revm-inspector** (revm); **secp256k1 0.30** (alloy-consensus) |
| `private_fork` | 6 | ark-bn254, aurora-engine-modexp, blst, ripemd, secp256k1 0.31 (revm-precompile fork); socket2 0.4.10 (hyper-fork) |
| `first_party_code` | 7 | alloy-rpc-types-eth, jsonrpsee-core (`evm_rpc`); axum (`evm_rpc`, `info_server`); clap (`node`); log4rs (`base`); lz4_flex (`base`, `net_utils`, `node`); url (`base`, `evm_rpc`, `node`) |
| `first_party_via` | 1 | **lru** (`base`) |
| `optional_only` | 2 | bs58, primitive-types |
| `open` | 5 | alloy-evm, axum-extra, blake3, ethers-core, sysinfo |

- `known_crate` and `private_fork`: the parent's manifest always asks for the crate, or can ask for it and code that holds Locations
  of the parent contains the crate's code or reaches it (`via`: through one function that has no Location of its own).
- `first_party_code`: no such parent, and a function with a Location of that first-party crate also holds a Location of the
  row's crate, or calls or loads a function that does. These are the candidates for direct dependencies of the first-party manifests.
  This is not proof: code of a dependency is often inlined past its parent. `first_party_via` is one step weaker.
- **secp256k1 0.30:** `0x1720370` holds Locations of alloy-consensus and calls `0x1756b90`, which calls `0x14353b0` with the Locations of
  secp256k1 0.30. alloy-consensus 2.1.1 and 2.5.0 both ask for it with `recovery`, `global-context` and `std`, and the global context is
  in #115. A reth crate could ask for it as well; their manifests are not cached.
- **revm-inspector:** alloy-evm 0.37.x always asks for `revm` 41, which always asks for revm-inspector 41. `revm` only
  re-exports the other crates and has no Location. The lock of the node must list it.
- **keccak-asm:** functions with alloy-trie and nybbles Locations (`0x141ff10`) contain its code, and below alloy-trie only alloy-primitives can
  ask for it. So alloy-primitives has `asm-keccak`.
- **lru:** `0x29cd450` (`base`) calls `0x2a5d0f0`, which calls `0x24a5e80`.
- bs58 has only serde_with as a possible parent, with a feature that nothing shows, so it is as open as the last five.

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
references, direct calls, jumps and `lea` of function starts. `manifests.json` has the dependency tables of eight cached packages; their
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

Next step: the callers of alloy-evm, axum-extra and ethers-core, which are only reached through vtables.
