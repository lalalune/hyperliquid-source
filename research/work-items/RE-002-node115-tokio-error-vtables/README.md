# RE-002 #3929 · Error and panic payload tables in node #115

Linux x86-64, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Thirteen complete functions, covering 89 bytes, match both the emitted compiler sections and the local executables byte for byte. The other six functions have one unresolved four-byte operand each. All 19 FDEs together cover 181 bytes. The compiler sections agree on 158 raw bytes and the local links on 159. All 157 bytes outside relocation fields match. No target-derived operand is inserted into any candidate.

## Role evidence

The script finds the local tables by symbol name and dynamic relocation before opening the capture. For each method, it checks the complete object section, relocations and linked function. In the capture it follows relative dynamic relocations from each table, checks the size and alignment, and requires the actual .eh_frame extent at every measured method. On Error tables, the Display supertrait table must agree on drop, size, alignment and Display. The short helpers can be identical across different types. Their role comes from surrounding methods and positions in these tables.

| Target table | Raw-equal methods | Methods with one unresolved field |
|---|---|---|
| Hyper 0x63f90d8 | source 0x14ce3d0, cause 0x15ae3e0, provide 0x14c58a0 | type_id 0x14c5960 |
| Hyper 0x640e5d0 | source 0x1742e80, cause 0x174ff10, provide 0x17414d0 | type_id 0x1741510 |
| Hyper 0x644ea50 | source 0x2cd9160, cause 0x2ac9c20, provide 0x2cac6d0 | type_id 0x2cac770 |
| StaticStrPayload 0x64c3188 | as_str 0x5ca61f0 | get 0x5ca61e0 |
| RewrapBox 0x64c3928 | get 0x5ca5de0 | Display 0x5caa270 |
| Axum candidate 0x644e708 | source 0x2cd3b60, cause 0x2cac660 | type_id 0x2cac760 |

The three 32-byte Hyper tables use the same two formatters. The Debug formatter references ConnectError. The 160-byte drop functions, 467-byte Debug formatter and 120-byte Display formatter all match the unmodified Hyper compiler output outside relocations. The one-byte provide methods are identifiable by the final Error table slot and those neighboring implementations. A return instruction alone would not identify them.

The two panic tables have distinct ownership. The 16-byte static string payload has a null drop slot. The rewrapped box has a 149-byte drop function. The 8-byte accessors share machine code but appear at different slots and have distinct local symbols.

The final 16-byte Error table fits an Axum error wrapping a boxed trait object. Its Debug method references Error and inner. Its 177-byte Debug and 16-byte Display methods match the corresponding Axum probe outside relocations. The probe drop function is 100 bytes while the target at 0x2c96e20 is 131 bytes. This packet retains that failed control and leaves existing neighbor registrations alone. A separate system-allocator probe produced a 79-byte drop, and 16 codegen units with jemalloc still gave 100 bytes. These observations support the boxed error shape only. The precise owner remains open.

All four local TypeId constants differ from their target counterparts. The three target Hyper tables agree with one another on the 16-byte TypeId. The records preserve separate hashes. No data or type identity credit follows from the instruction comparisons.

## Offline replay

Use rustc 1.95.0, the locked offline Cargo cache, GNU readelf, Python 3, Capstone and pyelftools. The H2 build reuses the source of RE-002-i3929-h2-tracing-log-census and the comparison lockfile from RE-002-node115-tokio-h2-atomic-waker. The smaller harness selects the Error trait for axum-core 0.3.4. From the repository root run

```sh
packet=research/work-items/RE-002-node115-tokio-error-vtables
scratch=$(mktemp -d)
for tag in a b
do
    python3 -B "$packet/compare.py" --build --h2-dir "$scratch/h2-$tag" --axum-dir "$scratch/axum-$tag"
done
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

Two clean compiler roots produced the same objects, executables and comparisons. `bodies.bin` contains the complete, unmodified measured compiler sections. `records.json` preserves the separate compiler and linker comparisons, the neighbor checks and the unresolved operands. The comparison rejects every single non-relocation byte flip, omitted field and neighboring slot substituted for a selected method. Use `--output-dir` with a fresh path to inspect environment-specific differences. No captured or compiled executable was run.

The default replay verifies the archived provenance digest and rechecks the fresh local executable against its own objects. It requires identical compiler sections and target evidence, allowing build-specific object hashes and local link details to differ between environments. Use `--strict-local` to require identical recorded local output as well. `--output-dir` writes a fresh standalone comparison for inspection.
