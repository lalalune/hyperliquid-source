# RE-011 #3922: storage-key compiler body and control-flow correspondence

Component: evm-rpc storage-read adapter. Target: Linux x86-64 hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base: ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf.

**New result:** an independently authored typed Rust candidate covers all 106
instructions of the 411-byte storage-key builder, with a 415-byte compiler body.
The four-byte difference is a long inverted sign branch and movement of its
failure block. All other instructions match after the explicit block mapping,
compiler relocation operands, and checked local branch displacements.
This is an **extent mismatch**, not raw identity or a new matched-window count.

## Scope and prior work

The prior [suffix implementation](../RE-011-node115-storage-key-suffix/README.md)
established the output relation and 258 vectors, but explicitly left compiler
comparison unmeasured. The [storage read packet](../RE-011-storage-read-115/README.md)
supplies the caller and layout leads. Its evidence was rechecked against bytes.
The catalogue seed list is empty for this target; the component assigns
src/node115-storage-key-builder to evm-rpc. At the base, no registry shard covers
0x3d47d20. The concat and cleanup helpers are already registered separately:
this packet claims no new helper coverage. Fetch of origin/main at
a3b36188d showed no newer change to these packets or the evm-rpc/storage-key crates.

Only this new evidence directory is changed. candidate.rs is a compiler probe,
not an integrated replacement crate. It copies the dynamic prefix, constructs
the 52-byte address/slot suffix, and concatenates two owned byte vectors.
The C-layout SlotKey expresses observed offsets 0..31 for the four limbs and 32..51
for the address; its original source type/name is unknown. No unlicensed inferred
source was consulted or copied.

## Reproduce

From the assigned Linux repository root, with installed Rust 1.95.0, Python
3.12.3, Capstone and pyelftools (exact versions in comparison.json):

    make doctor verify > work/worker44-doctor-verify.log 2>&1
    make reproduce > work/worker44-reproduce.log 2>&1
    python3 research/work-items/RE-011-i3922-evm-rpc-rebuild-storage-key/check.py
    cargo +1.95.0 test --offline --locked -j 2 --manifest-path src/node115-storage-key-builder/Cargo.toml

The checker performs two sequential one-CGU ThinLTO builds into ignored
work/worker44/replay-{a,b}, verifies complete function sections and actual
ELF RELA records, checks stored output without rewriting it, and runs only
authored Rust tests. --write explicitly refreshes the packet output.
It refuses Python -O, since checks use assertions. No captured binary is run.
The probe executable is linked only to obtain final ThinLTO objects.

The MIT allocator call-shape shim is reused unchanged from
RE-009-i3910-storage-key-builders-wave1/jem_shim.rs; its digest is recorded.
It uses libc allocation and is **not** a recovered jemalloc implementation.
The behavioral tests use the normal Rust test allocator. No Cargo graph or
external package dependency is introduced.

## Original observations and comparison

Coordinates are original ELF VAs. The checked executable FDE is
0x3d47d20..0x3d47ebb, file offset 0x3d46d20, FDE 0x125b038,
LSDA 0x304df8. The caller at 0x3d48716 directly calls this start.
target.asm contains this bounded body, source.asm the entire compiler section
at section-relative zero, and source-body.bin the unchanged 415 compiler bytes.

The compiler comparison uses these explicit source-to-target relative ranges:

| Source | Target | Bytes |
| --- | --- | ---: |
| 0 | 0 | 21 |
| 27 | 34 | 280 |
| 307 | 23 | 11 |
| 318 | 314 | 97 |

The remaining instruction is source js rel32 at 21 versus target jns rel8
at 21. The checker verifies exchanged taken/fallthrough successors, not merely
branch opcode removal. Each other local branch must reach its mapped instruction.
All 106 instructions are covered exactly once; no source bytes are spliced,
padded, patched or transplanted. There is no aligned full-body byte score.

Fourteen compiler relocation fields remain unplaced (four bytes each).
comparison.json preserves their types, addends, source symbols/section names,
original call sites, and target GOT/ELF relocation records:

- Allocation: slot 0x64df480 resolves to 0x6355830; the probe calls malloc.
- Copy: 0x64df508 has dynamic symbol memcpy.
- Sized free: 0x64df4a0 resolves to 0x635de30; probe _rjem_sdallocx
  has matching argument shape but an intentionally different implementation.
- Allocation failure: 0x64df498 resolves to 0x141e264, paired with the
  compiler's alloc::raw_vec::handle_error. That 21-byte FDE has no return
  instruction and calls two further failure handlers. Their nonreturning
  convention remains an assumption; transitive behavior is not proved here.
- Direct concat 0x3d9e820, cleanup 0x3d54580, and resume PLT 0x63f0a50
  correspond to the source concat, two-Vec drop and _Unwind_Resume symbols.
  Symbol-role checks reject substituting an unrelated source relocation.

Thus this closes the unmeasured compiler-body relationship for the suffix
builder while retaining call-target and exception-table gaps explicitly.

## Results and limitations

check.py passes: two builds yield identical full bodies, symbols and relocation
records; all six corruption controls reject (target/source opcode flips,
truncation, shifted target, omitted relocation, wrong conditional successor).
Two Rust tests pass: all 258 frozen vectors at eight prefix lengths
(0, 1, 2, 20, 52, 255, 256, 4096), their conditional Es examples, and a
nonuniform address/limb case with observed field-offset checks.

make doctor verify and make reproduce passed; the retained verification
summary records the separate existing crate check. Full-suite/catalogue checks
remain coordinator-owned. Raw helper implementations, native allocation failure,
native unwind/LSDA equivalence, runtime prefix provenance, integrated RPC behavior
and whole-ELF identity remain open. Safe vectors cannot exercise impossible
negative Vec lengths. No gate or shared registry changes are requested.

Next question: reproduce the target branch placement with independently justified
build provenance, and close the concat/allocator/unwind dependencies without
treating this structural correspondence as raw identity.
