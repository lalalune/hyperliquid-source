# RE-009 / #3910 / #11391: upstream BLAKE3 upper writer control

Component: storage. Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline: `02bb8b416d1454f04df2914c2f966362ab46f3c1`.
All target addresses are ELF virtual addresses. Static analysis only;
neither captured executable was run.

## Question and observations

The preceding [ABI probe](../RE-009-i3910-b-writer-abi/README.md)
left the upper buffered writer at 255 compiled bytes versus 260 target
bytes. Does using licensed upstream BLAKE3, including its real Write
implementation and native dispatch, resolve that difference?

The probe instantiates the production `src/node115-db/src/snapshot_root.rs`
with upstream `blake3::Hasher`, without an adapter or artificial padding.
Both builds retain its real destructor through a function pointer. The
only feature change is BLAKE3's `pure` feature. Neither executable takes
target-derived operands or bytes as build inputs.

| Complete body | Target | Native BLAKE3 | Pure BLAKE3 |
| --- | ---: | ---: | ---: |
| Present root, 0x4e51090 | 300 | 252 | 252 |
| Optional child, 0x5b269c0 | 316 | 268 | 268 |
| Buffered writer, 0x582c300 | 260 | 255 | 255 |

**Negative result: no match, no windows, no acceptance changes.** Both
compiled root drops pass allocation size 0x7a0 to deallocation on normal
and unwind paths, versus 0x798 in both target drops. The writer remains
five bytes short. Thus this exact upstream type/configuration does not
replace the target's payload. This does not exclude other BLAKE3 versions,
features, wrappers, private changes or original build configurations.
The native assembly census's BLAKE3 matches do not establish this Rust
layout or the update function's identity.

The records preserve full original target bodies after digest and actual
FDE checks, complete source STT_FUNC bodies, and all source linker fields,
operands and resolved GOT destinations. Disassembly is retained for both
builds. Target update slot 0x64df510 resolves to 0x160b3a0; that helper is
not claimed equivalent. No normalization is used to claim a target match.
Root extents, allocator sizes and writer extents independently reject the
candidate before helper equivalence. Helpers, data, vtables and whole-ELF
closure remain open. No source.path or evidence registration is appropriate
for these uncredited bodies; the existing registry is untouched.

## Sources and reproduction

Upstream crates are BLAKE3 1.8.5, arrayref 0.3.9 and constant_time_eq 0.4.2.
`upstream.sha256` pins the downloaded crates.io archives; their licenses
and sources are preserved in vendor. BLAKE3's original manifest is retained
as Cargo.toml.upstream. Its active manifest excludes unused optional and
dev dependencies so the measured std/pure builds resolve offline; no Rust,
C or assembly source is changed. Upstream Cargo.lock files are omitted to
obey RR-03. The probe lockfile has only local packages, with every dependency
patched to licensed repository sources. This is an experimental graph,
not a claim to have recovered the node's full Cargo graph.

Run from the repository root:

```sh
p=research/work-items/RE-009-i3910-b-writer-native
bash "$p/rebuild.sh"
python3 -B -m unittest discover -s tests -p test_storage_b_writer_native_115.py -v
CARGO_HOME="$PWD/work/storage-b/empty" cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/storage-b/native-tests -j4
python3 tools/byte_window_overlaps.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Linux x86-64, rustc 1.95.0 (59807616e; LLVM 22.1.2), probe edition 2021,
upstream edition preserved, opt-level 3, ThinLTO, 16 CGUs, overflow checks,
tikv-jemallocator 0.6.0 and gcc-13. `inputs.sha256` pins the probe, production
module and vendored files. Two successive rebuild invocations produced
identical comparison records; the second reused Cargo artifacts and is not
an independent clean-build reproducibility claim.

## Evidence

Change types: non-ui

Proof of change: real upstream native/pure implementations both reject the
remaining writer hypothesis, and expose an additional payload allocation
mismatch. Production Rust is unchanged because this negative result does
not justify replacing established semantics. The full storage denominator
and identity gate remain unresolved. Next recover the target payload's
field layout from upper constructors before testing another upstream type.

Test results: six focused Python controls and two Rust tests of the included
production module pass. Controls reject each source byte mutation,
truncation, altered relocation destination, target extent and attempted
credit, and enforce RR-03. The overlap checker exits zero with empty output.
`make doctor`, initial `make verify` and `make reproduce` passed.
`make catalogue-check` fails on pre-existing byte-coverage drift; this
packet changes no catalogue inputs. The full repository suite was stopped after failures in
`test_abci_i3923_relocations_115` (placed.bin differs from rebuilt output).
An earlier missing-FDE-index failure in `test_abci_closure_115` passed on
rerun after generating the index. See repository-test-partial.log; no
full-suite pass is claimed.

Runtime logs: offline.log retains builds and offline controls. No captured
node/visor execution, live state or network operation was used.

The refreshed upper candidate census reports 197 storage registrations and
no extent mismatches, with 76 candidate FDEs and 13 uncovered intervals
(22,209 bytes). It includes uncertain owner leads and is not the full
storage denominator. The first attempt lacked work/index/node-115-fde.tsv;
`make fde-index` followed by the existing table-prefix census succeeded.
The full candidate listing is retained in offline.log.
