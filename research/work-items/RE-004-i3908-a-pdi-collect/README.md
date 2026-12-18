# RE-004 / Issue #3908: PDI range collector (partial, uncredited)

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `e6b87194d8`. Owned lower-address slice, FDE
`0x22b3160..0x22b3298` (312 bytes); file offset is VA minus 4096.
No sibling shard or window is changed. Issue #11390's dependency closure is
not advanced by this first-party experiment.

## Question and result

Can a Rust Range map/collect reproduce the allocation and checked arithmetic
of this still-unregistered collector? The actual source module
`src/node115-assets/src/pdi_collect.rs` is imported by the harness. It produces
a complete 312-byte specialization, 233 raw-equal bytes, with **43 differences
outside object relocation fields**. This is **not a qualified match**.
No byte window, denominator, identity gate or data-equivalence credit is added.

The arithmetic loop at relative offsets 0x90..0xb6 agrees byte-for-byte.
The source spills the iterator pointer to the stack across allocation and
tests malloc's result before restoring it. The target keeps that pointer in
rbp and restores arguments before testing malloc's result. Instruction lengths,
loop padding and a branch displacement consequently differ. A plain u64 field
and a Cell<u64> field both gave the same partial result in the initial build;
this observation does not establish the original type or interior mutability.
A one-codegen-unit experiment inlined the collector into a 292-byte wrapper;
it is not the retained candidate. Scratch variants are not credited.

## Established semantics and independent implementation

The earlier [static range packet](../RE-004-node115-pdi-range/README.md)
provides decoded instructions, FDEs, resolved dynamic references and an observed
caller. This experiment consults those observations, not inferred source.
The new native-layout model places the PDI at +80 and maps `start..end` to
`pdi * 10000 + index`, collecting u64 words into a Vec. The ten leading words
are opaque layout placeholders. Compile with overflow checks enabled, as in
the target profile. Empty and reversed ranges do not multiply; indices are
not restricted to the 10,000-element namespace. Late addition overflow unwinds
a partially filled allocation. This panic-based model is separate from the
existing fallible streaming and `Pdi::perp_range` APIs.

Target calls reference allocation-error GOT 0x64df498, malloc GOT 0x64df480,
multiply-overflow GOT 0x64df870, add-overflow GOT 0x64df520, sdallocx GOT
0x64df4a0, and `_Unwind_Resume` PLT 0x63f0a50. Both arithmetic failures use
Location 0x64443f0 (`l1/src/asset/pdi.rs:32:14`). The compiled diagnostic path
names the reconstruction instead. Source symbols and target displacement
fields are retained separately: the malloc relocation is at a different offset
in the source. Shared masks are only a diagnostic here, never a match claim.
There are no scalar .rodata tables in the collector; the diagnostic Location,
transitive helpers, allocator state, exception tables and full ELF remain open.
No masked twin is registered. No binary-derived operand is inserted into code.

## Reproduce and checks

Python 3.12 with pyelftools, GNU objdump 2.42, rustc 1.95.0
(59807616e 2026-04-14), edition 2021 harness, opt-level 3, ThinLTO,
overflow checks, 256 library codegen units, jemallocator 0.6.0 with stats and
profiling. All Cargo dependencies are patched to existing vendor paths; the
lockfile has no registry URL. No captured binary is executed.

```sh
p=research/work-items/RE-004-i3908-a-pdi-collect
python3 "$p/verify.py" --rebuild
cargo +1.95.0 test --offline --locked --manifest-path src/node115-assets/Cargo.toml
python3 -m unittest discover -s tests -p test_assets_a_pdi_collect_115.py -v
python3 tools/byte_window_overlaps.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier authenticates the complete target and FDE, retains all differences,
and refuses an unexpected change in the partial status. Controls reject wrong
target bytes, arithmetic corruption and replacement of multiplication panic by
addition panic. Rust tests cover reversed/empty ranges with an overflowing PDI,
namespace crossing, exact u64 maximum, multiply overflow and a late carry.
These source tests do not constitute execution-based target equivalence.

See offline.log for actual outcomes, including baseline repository failures.
Next: explain the allocator call's register lifetime and reproduce the target
spill-free sequence before considering registration. Full assets identity
remains false.

## Iteration 8: allocation boundaries and codegen control

After rebasing onto `1aa8b0412f`, two additional source tests check the
allocation guards observed at 0x22b318a and 0x22b319b. Ranges of length
2^60 (beyond the signed allocation-size limit) and 2^61 (wrapped byte count)
both panic with capacity overflow before evaluating an overflowing PDI.
They do not request a large allocation: Vec rejects the capacity first.
This validates the reconstructed guard precedence, not target execution.

The register-allocation residual survives library codegen-unit settings
4, 8, 16, 32, 64, 128 and 512 with the otherwise unchanged verified profile.
All seven produce exactly the retained unmodified 312-byte object body,
including its 43 non-relocation differences. `codegen-results.json` retains
source relocation symbols and body hashes for each build. The script checks
the target digest, compiler identity, complete body and existing negative
status. Reproduce with:

```sh
python3 research/work-items/RE-004-i3908-a-pdi-collect/codegen_sweep.py \
  --target-dir work/assets-a-pdi-codegen
```

A separate exploratory two-unit build did not expose the standalone collector
symbol expected by the extractor; it is not a comparison result. The sweep
narrows a build-setting hypothesis but does not establish the target's CGU
count. No source operand, data address, byte window or acceptance gate changed.
The original negative results above remain intact.

Actual iteration-8 command output is in [iteration8.log](iteration8.log).
The fresh rebuild, seven-unit sweep, crate tests, assets-a tests and overlap
check pass. Catalogue checking reports an existing stale progress SVG; no
catalogue inputs changed here. The full 3,444-file suite was started and
remained in progress at packet capture; no full-suite success is claimed.
