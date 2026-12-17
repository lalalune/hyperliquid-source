# RE-002 #3929 · HeaderMap reserve and cleanup in #115

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can a locked http 0.2.12 build explain the reserve call at +736 and
the two TLS accesses? Foundation is the research allocation. All
addresses are ELF VAs. No component gates change.

## Evidence

Change types: non-ui

Proof of change: A probe inserting distinct header names produced a
902-byte try_reserve_one with the default allocator. Repeat with the
[sysroot census](../RE-002-i3929-sysroot-btree-fromiter-census/) allocator
ABI adapter. The 931-byte compiled section now matches the unlinked
[HTTP census](../RE-002-i3929-http-h2-hyper-tls-census/) section by SHA-256
and all 22 relocation records. The adapter models lowering only. The
default allocator build is the only one exercised by the Rust test.

The saved Rust sections include the 180-byte Vec destructor, 102-byte
Bucket destructor, 701-byte hash_elem_using and 807-byte try_grow.
Match complete .text FDEs outside their compiler relocation fields.
Use the lowest reserve copy at 0x14678d0 to predict shared symbols,
including two RandomState TLS references with signed offset −1104.
Compute the GOTTPOFF initial-exec to local-exec rewrites from compiler
registers. Both the move and the addition become register-preserving
immediate operations. Use the first Bucket copy at 0x1463c90 for
panic_in_cleanup and _Unwind_Resume. Both witnesses stay out of the
comparison. All PC32, PLT32 and GOTPCREL fields use S + A − P.

For each reserve body predict the next grow, preceding hash and
corresponding Vec in address order. Require seven pairs of Location
records for header/map.rs lines 1703 and 2206 at observed separations
of 504 or 528 bytes. Order the pairs by VA. For each Vec destructor
predict the closest preceding Bucket destructor. These choices are
layout hypotheses derived during exploration. The blinded test removes
the candidate cleanup operands and denies reads from the six reserve
bodies during planning. This verifies replay independence, without
claiming a prospective blind experiment.

| Rust section | Complete FDEs | Before | Placed |
|---|---:|---:|---:|
| http 0.2.12 try_reserve_one | 6 | 5,047 | 5,586 |
| alloc Vec drop | 8 | 1,315 | 1,440 |
| core Bucket drop glue | 1 | 96 | 102 |

Six existing vendored-crates comparisons gain 539 equal bytes. The
nine cleanup windows add 1,542 sysroot bytes. All 7,128 bytes match
without masking. Each +8 operand shift fails. Other controls corrupt
the TLS source, a Location pair and a call target. See
[comparison.json](comparison.json) for every address, field, original
difference and result. The remaining helpers, exact production graph,
type arguments and full ELF identity stay open. Next verify the seventh
reserve copy from independent RandomState and allocator references.

Test results: Run from repository root with Python 3.12.3, pyelftools
0.33 for rebuilding, GNU nm, rustc and Cargo 1.95.0. The probe uses
the published MIT or Apache-2.0 http crate and existing Rust sysroot
code. Cargo.lock pins transitive selections. No network or captured
execution. Static replay needs only Python and repository files.

```sh
p=research/work-items/RE-002-node115-deps-wave-http
bash "$p/build.sh"
python3 -B "$p/replay.py"
python3 -B -m unittest discover -s tests -p test_deps_wave_http_115.py -v
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [Offline build, comparison and tests](offline.log).
Use `bash "$p/build.sh" --write` to regenerate the compiler and comparison
records. Build products stay under work/.
