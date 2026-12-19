# RE-009 node 115: ed25519-consensus 2.1.0 signature verification (storage-p01 part list, issue 3910)

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

Two complete functions, 1,017 bytes, are equal to node 115 outside relocation fields when the published crate
`ed25519-consensus` 2.1.0 (with curve25519-dalek-ng 4.1.1, sha2 0.9.9, block-buffer 0.9.0) is built with rustc 1.95.0,
ThinLTO and 4 codegen units (see [offline.log](offline.log)):

| Address | Bytes | Function | Relocations bound |
| --- | ---: | --- | ---: |
| `0x169bb20` | 550 | `ed25519_consensus::VerificationKey::verify_prehashed` | 9/9 |
| `0x169bd50` | 467 | `ed25519_consensus::VerificationKey::verify` | 4/7 |

The unbound destinations of `verify` are the GOT slots of the SHA-512 IV and `Engine512::update`
(`0x64e2148`, `0x64e2150`) and the block-buffer finish at `0x5c5f540`, which is not registered.
rebuilt.bin holds the bodies as compiled; no field was filled from the target.

## Identification (observations)

`0x169bd50` loads the SHA-512 IV, hashes R, A and the message, reduces the digest with
`Scalar52::from_bytes_wide` (`0x168fc40`) and calls `0x169bb20`. That function checks the scalar with
`Scalar::from_canonical_bytes`, decompresses R, runs `vartime_double_base_mul`, subtracts and multiplies by the
cofactor: the cofactored check of ed25519-consensus. `0x169bd50` is reached through the GOT slot `0x64e2140` from
`0x36c8e41`. The owner table has no owner for either function; they are registered as `foundation` with
dependency `vendored-crates`, like the neighbouring `der` window, and are not first-party credit.

## Negative controls (`controls.py`)

| Control | verify_prehashed | verify |
| --- | --- | --- |
| unmodified (4 units) | 550 B, equal | 467 B, equal |
| codegen-units 1 | 498 B, not equal | 449 B, not equal |
| codegen-units 8 | 550 B, equal | 450 B, not equal |

## Replay

```sh
p=research/work-items/RE-009-node115-ed25519-consensus-verify
python3 $p/match.py --verify
$p/build.sh OUT
python3 $p/match.py --object OUT/release/deps
python3 $p/controls.py SCRATCH
python3 tools/run_tests.py --only tests/test_ed25519_consensus_verify_115.py
```

The build fetches the pinned crates from crates.io (`Cargo.lock`, `--locked`). Static analysis only: the capture is never
executed. Exception tables are not compared here. No gate changes. MIT.
