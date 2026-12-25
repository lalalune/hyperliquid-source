# RE-002 #11387: does hl-node reproduce more of node #115 with its cfg-if and const-hex releases?

- Component ID: `RE-002` (public dependency lock, issue #11387).
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation (three release builds of `src/hl-node` compared with the pinned binary by masked function bodies).
- Scope included: cfg-if 1.0.5 -> 1.0.4 (proven by `TypeId`) and const-hex 1.20.0 -> 1.14.1 (#115 has 1.14.0 or 1.14.1).
- Scope excluded: any claim that a matching body is the same function, new byte windows, other lock entries.

## Result

| Build | Matching functions | Distinct bodies | Lost | Gained |
| --- | ---: | ---: | ---: | ---: |
| main at `750c741401` | 11,614 of 22,827 | 8,020 | | |
| cfg-if 1.0.4 | 11,617 of 22,833 | 8,021 | 0 | 1 |
| cfg-if 1.0.4 and const-hex 1.14.1 | 11,617 of 22,818 | 8,023 | 2 | 5 |

"Lost" and "gained" count distinct bodies against main; `builds.json` lists each with its address in #115.

- **cfg-if 1.0.4 is now in `src/hl-node/Cargo.lock`.** The library source differs from 1.0.5 only in six documentation lines, so the
  difference in the build comes from the crate hash, which moves generic code between codegen units.
- **const-hex 1.14.1 is right but is not set yet.** With it hl-node contains `const_hex::arch::x86::decode_avx2` exactly as #115 has it
  at `0x167ac00` (975 bytes); 1.20.0 does not. It also brings cpufeatures 0.2.17 in place of 0.3.1; #115 has 0.2.x.
  Two wrappers of the action decoder (`0x2bd6070`, 74 bytes, and `0x421acf0`, 70 bytes) no longer appear as separate functions in that
  build. The change is in the manifests of `node115-alt-trading-action-deserialize` and `-serialize`, which 51 lock files
  under `research/work-items` include, so all of these must be renewed in the same change.

## Method

`cargo +1.95.0 build --release --offline --locked --bin hl-node` with `CARGO_PROFILE_RELEASE_STRIP=none`, otherwise the profile of `main`
(with `codegen-units = 16`), the same target directory for all three. const-hex was built from its cached archive (SHA-256
`83e22e0ed40b96a48d3db274f72fd365bd78f67af39b6bbd47e8a15e1c6207ff`) with the reduced manifest of
`RE-002-node115-p07-mempool-address-txs`. The archive of cfg-if 1.0.4 has SHA-256
`9330f8b2ff13f34540b44e946ef35111825727b38d33286ef986142615121801`. Both equal checksums in lock files of this repository.
`src/hl-node/vendor/cfg-if-1.0.4` is the archive without its tests, change log, lock file and CI files.

`compare.py` masks call targets and RIP displacements and compares functions of 32 bytes or more.

## Reproduce

```
python3 -B research/work-items/RE-002-i11387-cfg-if-const-hex-builds/compare.py verify
```

It checks each listed body against the binary and refuses a moved address. After new builds:
`compare.py record main=BINARY cfg-if-1.0.4=BINARY ...` (needs unstripped binaries).

## Limitations

- One build per variant. Equal masked bodies can belong to different functions, and the count includes generic code.
- These three builds used `codegen-units = 16`, which #115 did not (`RE-002-i11391-unset-codegen-units`). The numbers change without it.
- Machine code of the build scripts and proc macros was not compared.

Next step: set const-hex 1.14.1 in the two action crates and renew the 51 lock files in one change, after `codegen-units` is removed.
