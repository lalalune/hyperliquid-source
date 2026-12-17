# RE-012 #3911 transport · post-match dictionary insertion

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reviewed at `33442bde49da684d88d5f1572f0bed9e17e15c52`.
[Raw output](offline.txt) pins the tested Rust files and target bodies.

## Evidence

Change types: non-ui

Proof of change: The [driver study](../transport-lz4-compress-driver-115/README.md)
identified the end-minus-two write. The independent MIT no_std kernel only
implemented search probes. Their len-12 guard would reject valid late
insertions. The new small_reseed and large_reseed paths preserve the distinct
load bounds, ordered failure edges and checked addition before narrowing.
An initial make verify rejected editing README.md because the original
RE-012-lz4-dictionary-kernel-115 packet pins that file and lib.rs.
Both were restored. The standalone src/reseed.rs module imports the existing
kernel hash functions. Integration tests and the verifier include it by path.
The public library does not export it yet. No new dependencies. src/probe.rs remains a std single-probe test driver.
The net-utils writer already performs its own insertion for origin zero
within its input limit. Its checked conversion stays unchanged.

Observed ELF VAs, exclusive ends. The verifier cross-checks four index rows
against raw .eh_frame pcrel fields and decodes the complete bodies. The
writer calls at 0x5ab5d26 and 0x5ab5e3f resolve via relative relocations
at 0x64e77a0 and 0x64e77a8 to 0x477e950 and 0x477f040. Both pass the
address of a stack word in rdx to 0x477e7c0, which reads [rdx] at 0x477e7d1
and writes it at 0x477e8e2. The drivers reload that word in rbp.

| Observed operation | narrow VA | wide VA |
|---|---|---|
| call counter | 0x477ebb5 | 0x477f2b5 |
| branch below 2 | 0x477ebc3 | 0x477f2c3 |
| reject unsigned end-2 >= -load width | 0x477ebe0 | 0x477f2e0 |
| reject end+2 or end+6 above source length | 0x477ebf2 | 0x477f2f2 |
| carry after adding [rsp+0x98] | 0x477ec03 | 0x477f308 |
| store dx or eax with no old-cell load | 0x477ec14 | 0x477f324 |
| first instruction after store | 0x477ec19 | 0x477f328 |

Interpretation follows the driver study for source, origin and match end.
For end 10, a 12-byte source suffices for the narrow hash and 16 bytes
for the wide hash. One byte less fails before even a deliberately overflowing
origin. SeedError names the four local branch conditions. The table remains
unchanged up to the corresponding helper call. The returned bucket is a
Rust convenience. Synthetic counter values exercise local guards without
assuming the counter can produce them in ordinary compression.

Test results: 7 Rust integration tests and 80 generated comparisons pass.
For each width the verifier extracts displacement, multiplier, shift and
cell width from the linked instructions. It generates 32 normal positions
and eight boundary cases, including a truncated source, and checks all
4096 cells per case. A private copy of each unsigned above branch changed
to above-or-equal is rejected after re-decoding, independently of the ELF
digest check. Crate-wide cargo fmt --check reports pre-existing formatting
in tests/contract.rs. Changed Rust files pass rustfmt.

## Replay from repository root

Boat Linux AMD64, Python 3.12.3, pyelftools 0.32, Capstone 5.0.7,
rustc 1.95.0 (59807616e), edition 2024. The verifier builds a temporary
optimized rlib and generated test with rustc -O in work/. Only source-built
tests run. Cargo uses the locked crate in debug and release.

```sh
D=src/node115-lz4-dictionary-kernel
P=research/work-items/RE-012-node115-part-transport-04-proof
make doctor
make verify
rustfmt +1.95.0 --edition 2024 --check "$D/src/reseed.rs" "$D/tests/reseed.rs"
cargo +1.95.0 test -j2 --offline --locked --manifest-path "$D/Cargo.toml"
cargo +1.95.0 test -j2 --offline --locked --release --manifest-path "$D/Cargo.toml"
python3 -B "$P/verify.py" > work/transport04-replay.txt
diff -u "$P/offline.txt" work/transport04-replay.txt
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Static comparison of selected paths only. No captured execution, ABI or
helper identity, normalization masks, compiler-byte credit, registry
candidate or acceptance gate. Next question is which other callers can
supply a nonzero origin to the checked addition.
