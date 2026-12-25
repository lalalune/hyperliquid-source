# RE-002 #11389: revm-precompile KZG scalar reader and verify_kzg_proof (p09)

Two functions of Linux x86-64 node #115 (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301)
are equal, outside relocations, to a rustc 1.95.0 ThinLTO build of the published revm-precompile 36.0.3 source
(blst 0.3.17 backend) with zeroize 1.8.2. This packet registers one window, 0x5bebb30. The reader 0x5c1aec0 was
registered first on main by node115-i11390-p03-5c1aec0 (another published-crate rebuild) while this packet was
being built; it is listed in [withdrawn.json](withdrawn.json) with this build's comparison and is not registered here.

| #115 extent | bytes | raw-equal | function |
|---|---:|---:|---|
| 0x5c1aec0..0x5c1afc3 (withdrawn, registered by i11390-p03) | 259 | 253 | `revm_precompile::kzg_point_evaluation::blst::read_scalar_canonical` |
| 0x5bebb30..0x5bec90e | 3550 | 3408 | `<DefaultCrypto as Crypto>::verify_kzg_proof` (default trait method) |

The registered window's totals and operand bindings are in [offline.log](offline.log) and [comparison.json](comparison.json).

## Observations
- 0x5c1aec0 is reached only through GOT slot 0x64ec2a0, from two call sites in 0x5bebb30 (0x5bebcca, 0x5bebd1b).
- It calls blst_scalar_from_bendian (0x5d1ffd0) and blst_scalar_fr_check (0x5d1fe50) through GOT slots; both are
  registered native windows (BLST 0.3.17).
- Its error value 0x800000000000000e is `PrecompileHalt::NonCanonicalFp` (variant 13) after the niche of
  `Other(Cow<str>)`: Cow takes 0x8000000000000000, so the halt variants start at 0x8000000000000001.
- On the error path #115 writes the 32 scalar bytes back to zero one at a time: the `#[zeroize(drop)]` of
  `blst_scalar` in blst 0.3.17.
- The allocation list named 0x5c1aec0 "primeorder ProjectivePoint Mul"; that label is wrong.

## What decides the bytes (controls in offline.log)
- zeroize 1.8.2 (vendored under harness/vendor): its array zeroize ends with a compiler fence. With zeroize 1.9.2
  (what cargo resolves today; an optimization barrier instead of the fence) the result tag store sinks below the
  zeroing writes, read_scalar_canonical is inlined into verify_kzg_proof (3852 B) and 0 of 2 targets are equal.
- Codegen units are not decisive: the harness sets 256, and the cargo default (16) also gives 2 of 2.
- The exact zeroize 1.8.x patch release is not proven; 1.8.2 reproduces the bytes.

## Inference and unknowns
- #115 names a private fork, z_forks/revm-precompile, for this module (packet RE-002-i3929-zforks-byte-matches-wave5).
  These two functions are byte-equal to the published 36.0.3 source, which shows only that the fork left them
  unchanged. revm-precompile 41.0.0 has the same kzg_point_evaluation/blst.rs and PrecompileHalt.
- Tagged `dependency: vendored-crates`, component evm. No first-party credit.

## Method
Compiled bodies come from the post-LTO objects (`-C save-temps`); relocation fields are masked and every operand
is bound to the #115 target (GOT slots, callee extents, constant bytes). One PC32 operand of verify_kzg_proof
references the Once state at offset 192 of the TAU_G2 OnceLock (addend +188); rebuild.py resolves that offset
itself (the shared object reader returns the symbol bytes from offset 0). No relocation value is taken from #115
to build the bodies.

## Reproduce
```sh
python3 research/work-items/RE-002-i11389-kzg-scalar-p09/rebuild.py
python3 research/work-items/RE-002-i11389-kzg-scalar-p09/rebuild.py --build $TMPDIR/kb2
python3 research/work-items/RE-002-i11389-kzg-scalar-p09/control.py $TMPDIR/kc
python3 tools/run_tests.py --only tests/test_kzg_scalar_p09_115.py
```
The build is offline and locked. It needs the crates of harness/Cargo.lock in the cargo registry cache (the set of
RE-002-node115-vendored-p20-revm-crypto-display/harness) except zeroize, which is vendored.
