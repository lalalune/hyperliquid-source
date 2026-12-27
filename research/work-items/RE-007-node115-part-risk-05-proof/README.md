# RE-007 #3916 · Linux x86-64 #115 finite ratio placement

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The verification base is `3a2ab957b183a2955a8848616ff36a956d078d9c`
plus the library identified by SHA-256 in the log. The registry already
credits all 148 bytes to foundation under `node115-i3925-b7-vaults-14ca350`.
This replay tests the callable implementation in the crate and its
connection to the register projection. No additional coverage is claimed.

## Change and observations

The only implementation change is src/node115-finite-ratio-clamp/lib.rs.
The dependency-free no_std crate previously projected raw bits directly.
Its project_ratio now calls a typed checked_ratio core adapted from the
repository's MIT [batch 7 Rust reconstruction](../RE-007-node115-vaults-identity-batch-7/harness/ratio/src/lib.rs).
The emitted wrapper GOTPCREL edge verifies the connection. Keeping the
original numerator and separate denominator checks reproduces both paths
to one division. The existing vectors check raw results including negative
zero, strict negative epsilon, small divisors and overflow. The fixture
verifier is a separate Python evidence check, with no Rust dependencies.

The [prior packet](../RE-007-node115-vaults-identity-batch-7) checked target
literals and excluded three fields. Here the compiled core still differs
at all 12 bytes before placement. The verifier checks the addresses independently.

1. Decode the three known call sites from their containing FDE starts.
   Their shared slot 0x64e0058 has a RELATIVE addend of 0x14ca350.
   Look this up in .eh_frame_hdr and read the actual CIE/FDE.
   All 38 instructions through 0x14ca3e4 exclusive are reachable by
   direct CFG traversal. There are two returns and no helper calls.
2. Resolve each compiler PC32 symbol to its own eight bytes in .rodata.cst8.
   Search all of target .rodata, including unaligned positions, requiring a
   unique occurrence. Negative and positive epsilon resolve to 0x458fa0
   and 0x459ba0. Compute S + A - P using the object addend -4 and slot-derived
   entry plus object field offset. No target operand supplies a placement.
   Compare each predicted field separately and require exact equality
   elsewhere. The verifier fills a copy of the compiler output and checks the full result. The placed comparison is **148/148**
   with zero unexplained bytes. A flipped bit at +0x6b and a duplicate
   literal in a scratch pool must each fail independently.
3. The object's 24-byte CIE matches directly. Check the section-symbol
   PC32 relocation in the first FDE, recompute the CIE backlink and
   initial PC relative to their fields, and compare all 20 FDE bytes.
   The remaining wrapper unwind record is outside the comparison.

## Value checks

The local test executable runs only the independently authored Rust.
Both public projections must agree bit for bit with the integer-only model
in `tools/node115_finite_ratio_clamp.py`. The replay crosses 28 edge patterns
including signed zeros, signaling and quiet NaNs, negative thresholds,
subnormals and infinities. It adds 8,192 deterministic full-width pairs and
8,192 more pairs with nonnegative finite numerators and admissible divisors.
Of the 17,168 pairs, 9,831 reach the model's exact rational division and
ties-to-even rounding. All pairs agree, including rejected results with
a preserved numerator or an overflowing quotient. The 28 frozen cases
and the separate 21 Python verifier tests also pass.

## Replay from repository root

Use Python 3.11+ with pyelftools 0.33 and Capstone 5.0.7. The script runs
rustc +1.95.0 directly with edition 2021, x86_64-unknown-linux-gnu,
-O, overflow checks and object emission. The transcript retains code,
relocations, selected disassembly, controls and test output.

```bash
set -eo pipefail
p=research/work-items/RE-007-node115-part-risk-05-proof
s=src/node115-finite-ratio-clamp
mkdir -p work
make doctor >work/doctor 2>&1
make verify >work/verify 2>&1
python3 "$p/verify.py" >work/replay
python3 "$s/verify_vectors.py" >>work/replay
cargo +1.95.0 test --release --locked --offline -j2 --target-dir work/test --manifest-path "$s/Cargo.toml" -- --test-threads=1 | grep '^test tests::' >>work/replay
diff -u "$p/offline.log" work/replay
python3 tools/run_tests.py --only test_node115_finite_ratio_clamp.py test_shf_alloc_node115_finite_ratio_clamp.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Limits and handoff

This checks a placed function and an unwind record. It leaves the
original linker ordering, source types, units, caller semantics and runtime
MXCSR unresolved. The projection assumes nearest-even rounding, masked
exceptions and no DAZ/FTZ. No captured execution, registry or gate change,
linked node or hosted CI is claimed.
