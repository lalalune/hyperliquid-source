# RE-011 #3918 · EVM part 10 · node #115 SSTORE placement

Linux x86-64, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested checkout base `7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db`.
All addresses are ELF VAs. This packet adds a static verifier, compact logs,
a manifest and this report. The only crate change is tests/refund_limits.rs
(SHA-256 626459a8c1f81f6b8bc9afc9b657cc8c4bb647c49c1d8451afa36eb90a168e07).
New work is MIT.

## Observed gap and result

The seed list is empty. The handler 0x2994990 and host 0x2977910 have no
overlapping registered byte windows in the tested catalogue. The registered
foundation rows below serve the EVM handler. Comparing the actual
RE-001-node115-exact-copy-registration/placed-strict.bin excerpts to #115
leaves only PC-relative Location fields. RE-001-i11355-w14-copy-destination-table
and the strict copy evidence already address referent equivalence.

| Coordinator candidate | DW4 unlinked equal | strict equal | independently placed equal |
|---|---:|---:|---:|
| node115-xcopy-299f680 | 629/653 | 641/653 | 653/653 |
| node115-xcopy-299f910 | 328/336 | 332/336 | 336/336 |

These are placement upgrades to existing rows, zero new coverage. No registry
or gate edits. The test uses the unlinked compiler bytes and relocation
records retained by RE-002-i3929-dep-coverage-wave4 (revm-context-interface
41.0.0, MIT, rustc 1.95.0, lane_a_lib_cgu1). No new vendor build. offline.log
contains both complete object excerpts in hex, field offsets, ELF kinds,
addends, predictions, helper bindings, raw differences and selected disassembly.

## Static derivation

* Read actual .eh_frame FDEs at indexed offsets, check start and range,
  decode all instructions and check direct branch destinations against
  instruction starts in each of seven functions. This is a local CFG check.
  Handler calls at 0x2994a8e and 0x2994ada select the same host. Its next
  direct calls at 0x2994bcf and 0x2994e13 give the gas and refund bases.
* Three groups of .data.rel.ro records refer via R_X86_64_RELATIVE to
  gas_params.rs. Line 424 column 13 occurs three times. Two disjoint FDEs
  reference the same instance at 0x6443bb0 via 0x2991ca1 and 0x29926d1.
  Hypothesis tested before reading destination fields: the SSTORE helpers
  share that group and reproduce the peer layout around line 424.
  Peer FDEs 0x433c830 and 0x433cac0 identify offsets -72, -24, -48 and +24
  from 0x6486bb8. Each predicted record matches the peer path pointer,
  length, line and column. This grouping is an inference specific to this
  image. It predicts all four held-out displacements exactly.
* The peer calls identify subtraction and addition overflow routines,
  checked against registered labels and unique RELATIVE slots. For all
  eight fields compare little-endian signed S-4-P (PC32) or G-4-P
  (GOTPCREL, G is the slot VA). Compare every other byte directly.
  No normalization, code rewriting or destination operand reuse. The
  verifier rejects the equally labelled third group's first record for
  each helper and separately rejects a one-bit column corruption in each
  actual first record, independent of the outer digest check.

## Connection and limits

node115-sstore-warm has one std-only library, no external dependencies.
lib.rs executes warm resident writes and refund_delta. tests/contract.rs
checks prior vectors and state effects. The new integration test exercises
a dirty high-limb restore at both signed limits. The observed neg/jno
at 0x299f854 and add/jno at 0x299f8f3 distinguish intermediate negation
failure from restore addition failure. The five cases check both exact
limits, three failures, retained write, journal order, fixed-only debit
and refund publication. Faults project native overflow exits into owned
errors. See RE-011-sstore-gas-refund-115 and RE-011-node115-sstore-warm-source
for the value-path interpretation. The zero-original overflow site is
structurally compared only, with no reachability claim. Cold charges,
provider calls, host layout, unwind equivalence and whole-node behavior
remain outside this proof. No captured binary execution. The owned library
itself has no machine-code identity claim.

## Offline replay from root

Use Python 3.12, pyelftools 0.32, Capstone 5.0.7 and rustc 1.95.0
(59807616e, x86_64-unknown-linux-gnu). make doctor passed, analysis ready,
exact rebuild unavailable. make verify passed target digest and signature
then failed before edits in verify_packets on the independent digest mismatch
for ../../../src/exchange/src/perp_trade_limits.rs. Isolated checks follow.
Rust log retains test names and result lines, elapsed times vary.

```sh
P=research/work-items/RE-011-node115-part-evm-10-proof
mkdir -p work/ev10
python3 "$P/verify.py" >work/ev10/replay
cmp "$P/offline.log" work/ev10/replay
sha256sum -c research/work-items/RE-011-node115-sstore-warm-source/MANIFEST.sha256
cargo +1.95.0 fmt --manifest-path src/node115-sstore-warm/Cargo.toml -- --check
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-sstore-warm/Cargo.toml --target-dir work/ev10/build -- --test-threads=1
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

## Integrated replay

On 7e7d60e69b2e5b048a1e1b3d982e7a59b66d3b8c the compact catalogue omitted
`raw_difference_offsets` and the original verifier stopped with a KeyError.
The complete vectors are preserved from the original catalogue blob
`4c7bcc7e5942dd567cef0df50bffb7dcf3c51af8`. All retained fields of the
relevant rows agree with that version. The verifier independently recomputes
the byte positions from the candidate and #115 and checks the historical
positions, the relocation fields, the raw counts and the catalogue vectors
when present. The corrected offline run with rustc 1.95.0, Python 3.12,
pyelftools 0.32 and Capstone 5.0.7 on Linux x86-64 reproduces the original
comparison log byte for byte. The negative controls are unchanged.
