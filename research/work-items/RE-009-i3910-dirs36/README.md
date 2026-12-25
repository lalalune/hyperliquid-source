# RE-009 #3910 · Directory creation and formatting dependencies

The three linked compiler bodies match **3,695 of 3,695 bytes** in static Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. These were existing `foundation` ranges at `a0f078a4c5e002326e0258e0bcdb8ca86e56c232`. Their prior candidates matched 3,608 raw bytes and used 23 masked fields. All 67 compiler fields now have predictions with zero comparison masks. IDs, labels and dependency owners stay unchanged. No data range or component milestone is added.

| Start | Dependency and inferred role | Size | Prior raw | Prior masks | Predicted fields | FDE | LSDA |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- |
| `0x5c8f4c0` | `rust-std` · `DirBuilder::__create` | 3,615 | 3,544 | 19 | 63 | `0x13ccc08` | `0x3ff498` |
| `0x141ed40` | `rust-alloc` · `NulError` display | 57 | 45 | 3 | 3 | `0xca7408` | absent |
| `0x1500960` | `rust-core` · reference display adapter | 23 | 19 | 1 | 1 | `0xcb12a8` | absent |

## Scope and caller checks

The 18 references in `RE-009-i3910-storage-integration/edges.tsv` include seven indirect calls through slot `0x64e0940`, seven address loads through `0x64df738` and four direct `lea` instructions in `0x1535fd0`. Capstone checks every PC, instruction boundary, RIP field and target. The two GOT slots use ELF RELATIVE relocations. The four direct computations form the reference adapter's address. These observations do not imply 18 calls or runtime reachability.

The earlier `RE-012-recursive-directory-create-115` packet describes path creation policy. This packet tests compiler placement independently. The experiment uses the three previously identified function addresses, sizes and candidate roles. The successful `&&String` display probe establishes an ABI-compatible adapter. The original source-level type and function name remain ambiguous.

## Rebuild and replay

Run at the repository root with Python 3.12, Capstone 5.0.7 and the pinned artifact. The saved compiler export supports the first replay on its own. Full re-extraction uses Linux x86-64, rustc 1.95.0 (LLVM 22.1.2), the standard Rust sysroot and an ordinary native linker.

```sh
p=research/work-items/RE-009-i3910-dirs36
python3 -B "$p/verify.py"
bash "$p/build.sh" work/dirs36-positive
bash "$p/build.sh" work/dirs36-negative short
python3 -B "$p/verify.py" --positive work/dirs36-positive --negative work/dirs36-negative
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Both fixtures are MIT build-only users of public APIs. They use the MIT OR Apache-2.0 Rust sysroot and the repository's `RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs` adapter. Both builds used the same optimization level 3, overflow checks, PIE, 16 codegen units, ThinLTO and compiler temporary objects. `positive.log` and `negative.log` record the exact compiler, sources, sysroot library hashes and emitted objects on existing Boat 08, with one CPU at nice 17 and a 1,024,000 KiB virtual-memory limit. `offline.log` records local static re-extraction of those objects and an optimized Python replay. No compiled probe or captured node was executed.

`capture.py` selects whole ET_REL functions with compiler symbols, exact section boundaries, relocations and frame records. The positive build adds references to `std::fs::metadata`, `symlink_metadata`, `Metadata::is_dir` and `Metadata::is_file`. Both builds have identical unlinked bytes, field geometry and unwind records in the three requested functions. Their internal metadata helper differs after 517 common bytes. The 529-byte helper in `short.rs` has no qualifying peer. The 536-byte version in `main.rs` matches exactly one peer, `0x5c9c810`, reachable via exactly one GOT slot, `0x64e0930`. Both outcomes remain in `compiler.json`.

## Independent placement

`verify.py` checks the ELF digest and fills all three functions together, first with `00` and then `cc`, removing their FDEs from the search and rejecting overlapping peer extents. `predict.py` receives only the redacted image, inferred starts and compiler export. It must return identical candidate bytes and symbol assignments in both trials. The verifier reads `prior.json`, original candidate files and unredacted target instructions only after pinning the plan.

* For a disjoint compiled peer, search every same-size FDE for matching bytes outside the compiler relocation fields and require the compiler's normalized unwind record. All 23 disjoint peer templates select exactly one function each. Direct calls bind to those functions. GOTPCREL uses select RELATIVE slots that point to those functions.
* Two slots point at `usize` display `0x1689420`. Five disjoint fields in four matched users agree on `0x64df6c8`. Substituting `0x64e0a98` preserves the effective destination but changes the encoded bytes. The 48-byte NulError formatting literal occurs once at `0x44b69c`. `fmt::write` and `Formatter::pad` resolve through `0x64df6f0` and `0x64df720`.
* Three disjoint malloc fields and three sized-deallocation fields bind `0x64df480` and `0x64df4a0`. Their native destinations are `0x6355830` and `0x635de30`. These are call-site bindings only. The allocator adapter provides ABI users and carries no native allocator equivalence claim. Dynamic `memcpy`, `mkdir` and `__errno_location` use unique GLOB_DAT records. The PLT stub `0x63f0a50` resolves through the `_Unwind_Resume` JUMP_SLOT.
* The compiler's 42-byte unexpected-NUL string occurs once at `0x948f33`. One RELATIVE pointer to that string, followed by the compiler length and kind 20, identifies descriptor `0x64c2fb8`. The twelve PC32 labels select one aligned 48-byte switch table at `0x948184`. Relocation addends −4, 12 and 28 select its three 16-byte groups. Every reconstructed branch target starts a decoded instruction. The table and descriptor serve as disjoint witnesses only.
* Each zero-filled four-byte field receives signed `S + A - P` with the compiler addend. `predictions.json` records all 23 bindings and 67 fields. `placed.bin` concatenates the three resulting compiler bodies in the table's row order. The raw comparison applies no masks or relaxed instructions.

`comparison.json` retains the prior source hashes, masks and differences, all observed operand destinations and all 18 incoming references. The unwind comparison uses `tools/unwind_compare_115.py` for the complete range, normalized CIE and CFA program, personality identity, LSDA and types. The helper factors out address-dependent personality and LSDA pointer values. The packet records original CIE/FDE hashes and checks the 73-byte LSDA directly.

Controls include the short metadata helper, six deliberately substituted bindings, one changed switch label, a modified descriptor kind, a changed formatting literal and 70 separate single-byte corruptions. All were rejected. The placement depends on the inferred identities and agreement of shared compiler symbols between disjoint users. It does not reconstruct the entire original link or establish runtime filesystem behavior, dynamic-library implementations, allocator equivalence or full Storage identity.
