# RE-005 #3907 · Both parent paths through the certificate prefix

Serialization, Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b6d630bff3bc13168b74130e24bb48e812ec860c. Independent Rust in
src/node115-bincode-container-codec, src/lib.rs and tests/parent_prefix.rs.

## Reproduce

From repository root on Linux AMD64 with the versions in offline.txt run

    q=research/work-items/RE-005-node115-part-serialization-29-proof/parent-prefix
    bash "$q/run.sh"
    (cd "$q" && sha256sum -c MANIFEST.sha256)

Only local source and offline tests run. The log shortens checkout paths.
The script compares two independent rustc -O object reports, then exercises
the crate with its locked debug and release profiles.

## Evidence

Change types: non-ui. Proof of change: decode_header_start stopped after
the tag. decode_parent_prefix now consumes the optional timeout word and
common certificate prefix while preserving the next vector marker.
At linked ELF VAs 0x2cdc26a and 0x2cdc370 the direct and timeout paths
diverge. 0x2e3c6e5 reads an extra u64 before 0x2e3c700 joins 0x2e3c2e0.
Five calls test success tag 18 and store the words at +32 through +64.
The array result instead branches on tag 1 for failure and stores 32
success bytes at +72. The error sentinel is 0x8000000000000001.
The names are inferred. No domain interpretation of the words is needed.

Runtime logs: offline.txt includes ELF FDE bounds, caller excerpts, complete
reader hex, raw differences after placement, references and test results.
The seven compiled reader references resolve in the expected order.
Raw equality is 213/229 at 0x2cd7ac0, 115/115 at 0x2cd7ca0 and 306/316
at 0x58225c0. All 660 bytes agree after ELF PC32 and GOTPCREL placement
without masks. Both 16-byte PC32 tables agree at 0x60be8c and 0x935c24.
The slow path uses slot 0x64e7f78 where assuming the fast slot 0x64e6c40
gave differences at offsets 283,284,307,308. Both relative entries point
to 0x5822700. That helper matches only 5/14 raw bytes. The target stores
tag 3 before the two payload bytes and this build stores it last.

## Results and limitations

Test results: 20/20 per profile. The two new tests cover 9,102 cuts by
budget cases and 198 invalid markers across all word positions. All 660
single low-bit changes break placed equality. Base checks ran make doctor,
make verify (packet digest mismatch in src/node115-agent-erase-state/nonce.rs)
and make catalogue-check (overlapping windows, tools/byte_progress.py:498).
Full suite centralized. No new registry credit for previously compared
readers. Caller identity, unwind, final linkage, error helper identity and
whole-ELF equivalence remain open. Next follow the vector at 0x2e3c45e.
