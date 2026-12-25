# RE-002 #3929 · rand 0.8.5 at the #115 consensus shuffle boundary

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Static offline evidence only.

## Result for integration

Consider upgrading these existing rows together. The compiled shuffle references
the exact range symbol defined in a second codegen unit in this build.
No new text coverage or gate credit. No registry edits.

| Existing row | Bytes | Catalogue equal | Fresh raw equal | RELA fields | Equal after placement |
|---|---:|---:|---:|---:|---:|
| node115-thread-rng-shuffle-57e91c0 | 398 | 374 | 374 | 8 | 398 |
| node115-w2-thinlto-5a8a1d0 | 379 | 354 | 351 | 9 | 379 |

The [earlier external-slot result](../RE-002-node115-thinlto-external-slots-link/linked-comparison.json)
places offset 375 alone in the second row, explaining the extra three equal bytes.
Its 0.10.4/0.8.8 build label cannot distinguish the originating version.
This 0.8.5 replay supplies all nine fields, including the empty-range message
and Location. The [prior shuffle probe](../RE-010-node115-thread-rng-shuffle/README.md)
reported the first row separately.

## Observations

* The [site census](../RE-001-node115-thread-rng-site-census/README.md) lists
  0x4e37111 beside the shuffle. In caller 0x4e37090 the direct shuffle call is
  0x4e370d6. The call at 0x4e37111 reaches 0x5bb9340 (TLS slow path).
  At 0x57e9203 the loop shifts a copy of the current bound right 32 bits.
  Nonzero high bits branch to 0x57e92a0, passing zero in ESI and the bound
  in RDX to 0x5a8a1d0 at 0x57e92a9. Smaller bounds take the inline path.
  This agrees with public gen_index switching above u32::MAX. A 20-byte
  element is a layout inference. No claim that the large case ran.
* The range FDE is the 16-byte-aligned predecessor predicted from the compiled
  size and registered 0x5a8a350 peer. That peer's two LEAs select 0x93bb77
  and 0x64b9318. The latter immediately precedes the 16-byte shuffle's
  Location. The end of registered consensus network Location 0x64b0ca8
  predicts 0x64b0cc0 for our shuffle. Both shuffle Locations point to the
  same path. Each compiled Location's length, coordinates and R_X86_64_64
  path target are checked against data and RELATIVE entries, including the
  string terminator outside the Rust length.
* Three loads in peer 0x5a8a610 agree with the [rand link](../RE-002-node115-rand-link/README.md)
  BSS placement. Four registered helper FDE hashes and unique RELATIVE slots
  supply the GOT bindings. Helper names inherit catalogue ambiguity, including
  equivalent refill implementations. All 17 signed fields are evaluated as
  destination plus addend minus field VA. No mask, target operand input or
  modification of code. 52 raw byte differences in 68 field bytes.
* The two object .eh_frame PC32 records name the same text sections.
  The common 24-byte CIE matches. Recomputing CIE distance and initial PC
  and excluding four trailing DW_CFA_nop alignment bytes only in shuffle
  reproduces both 76-byte FDEs, including all range and unwind instructions.

## Provenance and limits

[Inventory](../RE-002-node115-vendor-inventory/inventory.json) and
[build provenance](../RE-002-build-provenance/provenance-115.json) agree
with four observed paths and first vendor offset 0x439fa2. Zero literal
z_forks/rand/ hits cannot exclude local edits. The verifier checks the archive
against the inventory checksum and compares 26 source files with the registry
tree. Two observed coordinates are tested through compiled code and data.
Neither complete vendor identity nor original features, lock or private
caller types are established.

The MIT probe adapts [the 16-byte probe](../RE-010-node115-rand-shuffle-16-5a8a610/probe/),
retaining its package name and lock for reproducibility. It takes the
shuffle address for `[u8; 20]` and uses four CGUs,
ThinLTO, opt-level 3 and overflow checks. Pins include rand_chacha 0.3.1,
rand_core 0.6.4 and getrandom 0.2.17. These are replay choices.
A final-crate-only remap left registry paths in the object. Applying the
prefix map to all crates via RUSTFLAGS reproduced both vendor paths.

## Evidence and replay

From the root with hydrated artifact, FDE index, cached locked crates,
rustc +1.95.0, Capstone 5.0.7 and pyelftools 0.32. Initial cache preparation
used `cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu` in
the scratch copy of the pinned probe. No captured executable was run.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-rand-0-8-5-proof
make doctor
make verify
python3 -B "$p/verify.py" >work/rand-replay.log
cmp "$p/offline.log" work/rand-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```

[Verifier](verify.py) builds with Cargo offline, locked, two jobs and
-Csave-temps in a fresh ignored directory. [Raw log](offline.log) includes
object hex, ELF relocations, target differences and helper hashes. Four
one-bit corruptions test both code and field comparisons. Three alternate
placements test the other message copy and the other shuffle Location at
both uses. All seven must fail. Compiler-private symbol suffixes may vary
with build paths. No runtime, hosted CI or full-suite claim.
