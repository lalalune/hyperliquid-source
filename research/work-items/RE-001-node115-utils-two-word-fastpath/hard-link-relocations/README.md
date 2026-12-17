# RE-001 #3929 — resolve the startup hard-link callback and allocating calls

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `13b9d7a74d7f8dbc8e02fc32ec815e673390209f`. Foundation rust-std
dependency used by [the startup transition](../startup-periodic-link/README.md).
MIT checker. Compiler sections in linked.bin and log retain the Rust
project's MIT OR Apache-2.0 terms, copyright the Rust Project Developers.

## Evidence

Change types: non-ui

Test results: Two fresh post-ThinLTO builds in separate scratch directories
agree on selected sections and relocation records. Linux x86-64, Python
3.12.3, GNU readelf 2.42, rustc 1.95.0 (59807616e). From repository root

```sh
q=research/work-items/RE-001-node115-utils-two-word-fastpath/hard-link-relocations
mkdir -p work
python3 "$q/rebuild.py" >work/audit-hard-link.log
cmp work/audit-hard-link.log "$q/offline.log"
cmp work/audit-hard-link.bin "$q/linked.bin"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [offline.log](offline.log) includes FDEs, compiler and linked
hex, symbol resolutions, addends, hashes and controls. The checker writes
a minimal probe in work and runs
`rustc +1.95.0 -O -Clto=thin -Csave-temps -Ccodegen-units=1 probe.rs`.
Neither probe nor captured ELF runs. This uses the installed sysroot's
licensed bitcode, without a rebuild of the standard library from source.

Proof of change: the RIP call at ELF VA 0x38d803d reaches RELATIVE slot
0x64e9560 and thus std hard_link. The prior [ThinLTO
comparison](../../RE-002-node115-thinlto-constant-references/README.md)
left offsets 722 (PC32 outer callback) and 737 (PLT32 allocating adapter)
in that body and offset 411 (PLT32 same adapter) in the outer callback.
All twelve bytes now agree. Both references to the nested callback
also resolve. The nested callback was already exact.

## Comparison and controller handoff

Complete linked ELF FDEs, no masks, no padding. Replace the first two
existing candidates only, preserving prior evidence. Use binary offsets
in linked.bin and the linked SHA-256 values by window ID in offline.log.

| Existing ID | VA half-open | Offset | Prior raw | New raw |
| --- | --- | ---: | ---: | ---: |
| node115-thinlto-5c9cce0 | 0x5c9cce0..0x5c9cfda | 0 | 754/762 | 762/762 |
| node115-thinlto-5c81610 | 0x5c81610..0x5c817b1 | 762 | 413/417 | 417/417 |
| node115-std-5c80680 | 0x5c80680..0x5c806c0 | 1179 | 64/64 | 64/64 |

All 22 fields are filled from compiler relocation records with signed
S + A - P on initially zero fields. Placements use existing symbol/FDE
bindings, the ELF's named GLOB_DAT slots and one RELATIVE descriptor
matching the compiler's 42-byte NUL diagnostic plus length and error
payload. No displacement comes from compared target instructions.
Each placement shifted individually by one and each first opcode flipped
individually fails full equality. The addresses were known before this
experiment. These are confirmations of linkage at that layout.

The shared allocating adapter at 0x5c78ed0 has the registered symbol
but this probe emits 157 bytes versus 159 in the target. Its placement
is used as an input only. No credit for that body, additional .text,
first-party bytes, behavior, whole ELF or any gate. Next compare that
adapter under the prior allocator profile and disambiguate the CString
constructor GOT reference against both identical alloc candidates.
