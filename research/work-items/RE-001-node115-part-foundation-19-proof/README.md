# RE-001 #3906 · Foundation · Command construction · worker 19

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested source base `bba22bb63cb4b1e39516eee1911ce640fd55de4a`.
Can independently identified callees resolve the last three relocations in
two existing Rust std windows? All ranges below are original ELF VAs, end exclusive.

## Observations

| Existing candidate | .eh_frame range | Previous equal | Linked equal |
| --- | --- | ---: | ---: |
| node115-thinlto-5c94bb0 (Command::arg) | 0x5c94bb0..0x5c94ca2 | 239 | 242/242 |
| node115-thinlto-5c94cb0 (Command::new) | 0x5c94cb0..0x5c95025 | 879 | 885/885 |

The two calls at 0x5c94bc6 and 0x5c94dca use RIP-relative slot
0x64df718. Its R_X86_64_RELATIVE addend is 0x141e960. The direct call
at 0x5c94feb targets 0x5c75080. See offline.log for instruction bytes,
disassembly and hashes. All 40 decoded jump destinations land on
instruction boundaries inside the respective FDEs. This check does
not establish exception reachability.

## Inference and placement

The verifier pins the RE-002-node115-thinlto-std-vendor-census relocation
records and the constant-references partial compiler outputs (same prefix).
Those rustc 1.95.0 sv1 objects used ThinLTO, overflow checks and tikv-jemallocator.
The remaining fields start as four zero bytes each. A fresh minimal std
ThinLTO compilation identifies the referenced symbols. The two GOTPCREL
offsets agree exactly. The fresh default allocator build differs in layout.
Its constructor cleanup PLT32 field is +0x317 versus +0x33c in the census.
We associate the first PLT32 cleanup with CStringArray drop glue, leaving
the later unwind call as previously linked. This association is an inference
tested by the full comparison.

The import-link packet supplies separately linked callee bodies checked
against entire target FDEs (378 and 221 bytes). The wave4-census lists
the fresh byte-slice CString symbol among two identical compiler candidates.
No unique original symbol is claimed. The converter has exactly one relative
slot. Use its address for GOTPCREL and the drop entry for PLT32. Compute
S + A - P with A = -4 from the compiler records before reading either
caller for comparison. No target instruction bytes enter the prediction.
No masks. Twelve field bytes placed, nine newly equal. Each single low-bit
displacement mutation fails full comparison.

## Evidence

Change types: non-ui

Test results: Run from the repository root with the authenticated artifact,
Python 3.12, pyelftools, Capstone 5.0.7 and rustc 1.95.0 on Linux AMD64.

```sh
p=research/work-items/RE-001-node115-part-foundation-19-proof
make doctor
make verify
cargo +1.95.0 test --offline --locked -j2 --release --manifest-path src/node115-command-construction/Cargo.toml --target-dir work/f19cargo
python3 -B "$p/verify.py" >work/f19-replay.log
diff -u "$p/offline.log" work/f19-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: Two dependency window upgrades for coordinator review.
The replay uses pinned earlier compiler products and rebuilds symbol evidence
only. It does not regenerate the sv1 harness or reprove prior placements.

Runtime logs: offline.log and tests.log. Three Rust integration tests cover
classification before NUL conversion, substitution, sticky state and argv
growth. The first repository verification exceeded its shell timeout during
packet checks and passed on retry.

## Scope and next step

The assigned lib.rs owns program and argument buffers. src/probe.rs
checks pointers and formats vectors. Cargo resolves the sibling
node115-owned-cstring, despite the historical bundled cstring snapshot.
Its finalizer context at 0x141e170 was already registered separately.
The independent crate's tests are behavioral checks only. Byte identity
here applies to linked sysroot code. No captured execution, process launch,
full native layout, allocator or unwind equivalence claim. Next verify
landing-pad selection against the constructor LSDA. No gate changes.
