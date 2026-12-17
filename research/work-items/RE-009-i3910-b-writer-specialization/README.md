# RE-009 / #3910 / #11391: upper buffered hash writer specialization

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `7b1525d4c953dfba48c967ce3d2e3e37ab402480`.
All addresses are ELF virtual addresses. Static analysis and independently
compiled Rust only; no captured executable was executed.

## Bounded question and result

Does exposing the infallible full-write result explain why the upper writer
at 0x582c300 differs from the lower root writer studied by storage-a?
The two builds differ only in the `inline-write` feature, which adds
`#[inline]` to the independently authored `Write::write` adapter. Both use
the actual `node115-abci-blake3` implementation and existing production
`src/node115-db/src/snapshot_root.rs`, rather than a layout-only payload.

| Body | Target | Default build | Inline write build |
| --- | ---: | ---: | ---: |
| Present root, 0x4e51090 | 300 | 300 | 300 |
| Optional child, 0x5b269c0 | 316 | 316 | 316 |
| Buffered writer, 0x582c300 | 260 | 350 | 255 |

**Negative result: neither helper matches. No windows or gate changes.**
Equal root extents do not prove root identity or authorize twin credit.
No operands were patched, placed or taken from the target for compilation.
No byte masks are used to claim equality. The source excerpts in records.json
are unmodified linked bytes, with original linker reference records.

## Observations

The two target root drops call 0x582c300 on their boxed branch. Both free
0x798 bytes and visit optional children at a 24-byte stride; the optional
drop additionally skips the capacity niche 0x8000000000000001.
The target writer tests the poison byte at +0x18, reads length +0x10,
and calls the writer through the loaded pointer from GOT 0x64df510.
After the call it clears the poison byte and uses the pre-call buffer length
as the completed position. There is no `io::Result` error dispatch there.

Exposing the full-write return reduces the independent helper from 14 to
nine linker references and removes the WriteZero/error cleanup paths.
It does **not** close the remaining difference: the target retains six saved
registers including RBP and a 24-byte frame; the inline build uses five and
16 bytes. The target's loop exit at 0x582c36b branches using the length
already in R15, whereas the build reloads the length at helper +0x71.
The separate target bounds-failure block precedes the buffer drain; the
build's corresponding block is later. Raw disassemblies preserve this
negative result, including unwind paths.

Inference: full-write visibility explains the major specialization, but not
register allocation, reloads or block placement. It does not establish a
unique original inline annotation, LTO setting, or CGU count. This is bounded
build-setting evidence for #11391, not a native-library identity claim.
Next compare the update signature and alias/effect information across the
crate boundary before crediting either upper root twin. BLAKE3 update,
transitive calls, literals, vtables and whole-storage identity remain open.

## Reproduction and evidence

Run `bash research/work-items/RE-009-i3910-b-writer-specialization/rebuild.sh`
from repository root, then
`python3 -B -m unittest discover -s tests -p test_storage_b_writer_specialization_115.py -v`.
The rebuild regenerates records for review. Both builds use edition 2021,
rustc 1.95.0 (59807616e; LLVM 22.1.2), opt-level 3, ThinLTO, 16 CGUs,
checked overflow, tikv-jemallocator 0.6.0 and GCC 13.3.0. All dependencies
are local patches; Cargo.lock contains no registry URL.

Change types: non-ui

Proof of change: the controlled pair narrows the upper writer mismatch from
90 excess bytes to five missing bytes, with neither candidate credited.
Target FDE extents and full target digest are rechecked. Offline controls
reject every single-byte mutation and truncation of the six source bodies,
a changed target extent, and attempted equality credit.

Test results: see offline.log for the actual builds and checks. The database crate has 158 passing offline tests. `make verify`,
`make reproduce` and the zero-overlap check pass. `make catalogue-check`
reports byte-coverage drift (this packet changes no registry). A
regeneration succeeded; unrelated generated changes were not retained. The
full repository suite was stopped at suite 52/3092 for integration; no
full-suite pass is claimed. Only this evidence commit was reapplied to
origin/main after older local registry history caused the first merge to
fail its overlap gate; that history is preserved on a backup branch.

Runtime logs: offline.log. Target disassemblies and records.json retain the
original observations. No production code was changed because the helper
identity question remains unresolved; no new compiled window is registered.
The upper census at this baseline has 74 candidates, 16 uncovered (22,278
bytes), and 197 storage registrations with no extent mismatch. This union
includes ownership leads and is not total_function_windows.
