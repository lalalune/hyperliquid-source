# RE-001: the #115 key draw 0x2e22690 is a relocation-qualified rustc 1.95.0 rebuild of ecdsa 0.16.9 `SigningKey::<k256::Secp256k1>::random::<ThreadRng>`

- Component ID: foundation (issue #3906, RNG callers); registered as a
  `vendored-crates` dependency window
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: base `7278bdc256`
- Claim status: observation for the bytes and constants. The complete FDE
  `0x2e22690..0x2e22d60` (1,744 bytes) equals a clean-room rebuild in all
  1,636 non-relocation bytes. Its 27 relocation fields resolve to the
  expected #115 functions and to three constants with the same bytes. Crate
  versions and the codegen-unit split are build choices (see Results and
  limitations).
- Scope included and excluded: this one FDE, the only callee that the
  [site census](../RE-001-node115-thread-rng-site-census/README.md) found
  receiving the handle from the `thread_rng()` getter `0x5bb9730`, and the
  only caller of the draw
  [`0x273fe80`](../RE-001-node115-thread-rng-nonzero-scalar/README.md).
  Excluded: its two callers `0x2ae41e0` (11,142 B) and `0x2cde430`
  (10,657 B), which the ownership ledger ties to abci and node-runtime
  Locations, and the k256 callees, which already have windows.

## Reproduce

From the repository root, with rustc 1.95.0 (`59807616e`, LLVM 22.1.2), the
pinned artifact, Python 3.12 and Capstone 5.0.7:

```sh
python3 -B research/work-items/RE-001-node115-thread-rng-signing-key/verify.py
```

This offline check re-reads the target FDE and the three constants and
compares them with [rebuilt.bin](rebuilt.bin) and the constants recorded in
[records.json](records.json). It re-derives every binding, the references
and the eight controls and requires `records.json` to match. It imports the
object parser of the draw packet's `verify.py` and the reference scan of the
site census. To rebuild:

```sh
export CARGO_TARGET_DIR=$PWD/work/signing-key/deps
cargo +1.95.0 build --release --locked --offline -j4 \
  --manifest-path research/work-items/RE-001-node115-thread-rng-nonzero-scalar/Cargo.toml
bash research/work-items/RE-001-node115-thread-rng-signing-key/build.sh work/signing-key/out "$CARGO_TARGET_DIR/release/deps"
python3 -B research/work-items/RE-001-node115-thread-rng-signing-key/verify.py --objects work/signing-key/out
```

The dependencies are the draw packet's lockfile (k256 0.13.4, ecdsa 0.16.9,
elliptic-curve 0.13.8, subtle 2.6.1, rand 0.8.5). [build.sh](build.sh)
compiles [signing.rs](signing.rs) as an rlib with `-C codegen-units=4
-C relocation-model=pie`, then links [main.rs](main.rs) with
`-C lto=thin -C relocation-model=pie` and `-C save-temps`. `--objects`
extracts the instance and the constants it loads from the post-ThinLTO
objects and requires the committed bytes, relocations and constants. It
also requires that the draw is called, not inlined. `--objects OUT
--variant` compares a build control without requiring `records.json`. The
captured node is never executed.

## Evidence

Target observations (Capstone over the pinned bytes):
- Arguments: RDI = output (kept in RBX), RSI = `&mut ThreadRng`. RSI goes
  unchanged to the draw `0x273fe80` at `0x2e226b7`, which writes the 32-byte
  scalar to `[rsp + 0x10]`. The frame is `0x17a0` bytes with an inline stack
  probe (`sub rsp, 0x1000; mov qword ptr [rsp], 0; sub rsp, 0x7a0`).
- The body copies blocks with `memcpy` (GLOB_DAT slot `0x64df508`, loaded
  once into R12) of `0x98`, `0x3c0`, `0x3c0` and `0x780` bytes. It then
  calls four k256 functions through GOT slots: `lincomb` (`0x2f27c80`),
  `FieldElement::invert` (`0x2f1f670`), `ProjectivePoint::to_affine_internal`
  (`0x2f2c880`) and `<AffinePoint as ConditionallySelectable>::conditional_select`
  (`0x2f340b0`), the last with RDI = output + `0x20`.
- It returns the scalar at output `+0x00..+0x20` (`0x2e22d3b`..`0x2e22d49`).
- The three constants it loads RIP-relative, decoded as k256 `FieldElement`
  values (five 52-bit limbs):

| #115 address | Bytes | Value | Loaded by |
| --- | ---: | --- | --- |
| `0x617dd8` | 120 | secp256k1 generator G as a projective point (x, y, z = 1) | 7 loads (`+0x2c`..`+0x86`); the last z limb is stored as 0 |
| `0x644d60` | 120 | projective identity (x = 0, y = 1, z = 0) | 8 loads (`+0xdd`..`+0x146`) |
| `0x644dd8` | 88 | affine identity (x = 0, y = 0, infinity = 1) | 6 loads (`+0x63a`..`+0x685`) |

Together with the match this is ecdsa `SigningKey::random`: the
`NonZeroScalar` draw, then `PublicKey::from_secret_scalar` inlined as
`(G * k).to_affine()`, whose result goes to the verifying key at `+0x20`.

Comparison ([records.json](records.json) `records[0]`): 1,744/1,744 bytes,
1,636 raw-equal, 108 relocation bytes in 27 fields, and 1,636/1,636
non-relocation bytes equal (`byte_progress.compare`, relocation-qualified).
Each field is resolved in the #115 bytes:

| Offset | Type | Rebuilt symbol | #115 destination |
| ---: | --- | --- | --- |
| 40 | PLT32 | `NonZeroScalar::<C>::random` | `0x273fe80`, window `node115-rand-thread-rng-nonzero-scalar-273fe80` |
| 47, 62, 77, 92, 107, 122, 137 | PC32 | 120-byte `.rodata` constant | `0x617dd8` (G) |
| 206 | GOTPCREL | `memcpy` | slot `0x64df508`, GLOB_DAT of the undefined dynamic symbol `memcpy` |
| 224, 239, 254, 269, 284, 299, 314, 329 | PC32 | 120-byte constant | `0x644d60` (projective identity) |
| 1447 | GOTPCREL | `k256::arithmetic::mul::lincomb` | slot `0x64e1550 -> 0x2f27c80` |
| 1473 | GOTPCREL | `FieldElement::invert` | slot `0x64e10d8 -> 0x2f1f670` |
| 1582 | GOTPCREL | `ProjectivePoint::to_affine_internal` | slot `0x64e10e0 -> 0x2f2c880` |
| 1597, 1612, 1627, 1642, 1657, 1672 | PC32 | 88-byte constant | `0x644dd8` (affine identity) |
| 1703 | GOTPCREL | `<AffinePoint as ConditionallySelectable>::conditional_select` | slot `0x64e10e8 -> 0x2f340b0` |

Every field that names one rebuilt constant must resolve to one #115
address, and the #115 bytes there must equal the whole rebuilt constant. The
called functions are cross-checked against the registry windows that cover
them and whose labels name them: `node115-thinlto-2f27c80`,
`node115-ovf-vendor-2f1f670`, `node115-ovf-vendor-2f2c880` and
`node115-ovf-vendor-2f340b0`.

References (`records.json` `reach`): two direct calls, `0x2ae55c1` in FDE
`0x2ae41e0` and `0x2cdf6c7` in FDE `0x2cde430`; no slot or raw pointer
holds `0x2e22690`. The census found that both callers get the handle from
the getter (`0x2ae55a4`, `0x2cdf6aa`) and pass its stack cell here.

Controls (all rejected by `verify.py`, recorded in `records.json`):
- one immediate changed in the target (`mov edx, 0x98 -> 0x90`) or in the
  rebuild (`mov edx, 0x3c0 -> 0x3c8`);
- one bit of the #115 generator constant flipped;
- the draw call moved by 16 bytes;
- the `lincomb` call pointed at the next slot;
- the `conditional_select` call pointed at the `to_affine_internal` slot;
- the first generator load moved by 16 bytes;
- the `lincomb` relocation dropped from the list.

Build controls ([validation.txt](validation.txt)): two clean builds give
the same records, and the draw in the same build still matches `0x273fe80`
under the draw packet's checks. `-C relocation-model=pic` gives the same
bytes. Other codegen-unit counts for the probe crate do not match: with 1
or 2 units both the draw and `from_secret_scalar` are inlined into a
2,321-byte `SigningKey::random`; with 3 units the draw is inlined and
`from_secret_scalar` is called (591 bytes); with 8 or 16 units both are
called (63 bytes).

## Implementation and comparison

The probe ([signing.rs](signing.rs), MIT) takes the address of the generic
instance `SigningKey::<Secp256k1>::random::<ThreadRng>` of the public ecdsa
and rand APIs. No first-party code changes. The registry gains one window,
`node115-ecdsa-thread-rng-signing-key-2e22690` (`foundation`, dependency
`vendored-crates`, 1,744 bytes, relocation-qualified, not raw-equal). It is
counted in #115 totals and the dependency table, not as reconstructed
first-party code.

## Results and limitations

- With this window, the getter `0x5bb9730`, this key draw, the draw
  `0x273fe80` and the four k256 functions this one calls all have registered
  windows. On this path only the two large callers have none.
- Four codegen units is a build device: it reproduces the #115 inlining (the
  draw out of line, `from_secret_scalar` inline). The node's unit split is
  not established.
- Versions: the binary has no k256, ecdsa or elliptic-curve version string.
  The probe uses k256 0.13.4 and ecdsa 0.16.9 from the draw packet's lock;
  the callee windows are labelled k256 0.13.3 (`lincomb`) and 0.13.3/0.13.4
  (the others). k256 0.13.3 was not rebuilt here.

Next question: which first-party code in the 11,142-byte `0x2ae41e0` and the
10,657-byte `0x2cde430` calls `SigningKey::random(&mut thread_rng())`, and
what does each do with the key?
