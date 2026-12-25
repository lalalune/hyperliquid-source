# RE-005 #3907 · Where do the two four-word reader panic slots lead?

Serialization, Linux x86-64 #115 artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4c181ff9541161092e9f23eedf2bed69efb8d304. Static only.

## Observation

wire-locations stopped at two dynamic libstd imports from the reader.
Linking the installed matching-toolchain core archive before libstd
produces RELATIVE entries to both helpers and their downstream calls.
All five destination addends match in each build. ELF virtual addresses
follow. Names are inferred from the linked Rust dependency and bytes.

| Call | Target slot | RELATIVE destination | Linked role |
| --- | --- | --- | --- |
| 0x2cd7f99 | 0x64df830 | 0x1680c10 | Option unwrap_failed |
| 0x2cd7fa6 | 0x64df848 | 0x1681e40 | panic_const_sub_overflow |
| 0x1680c23 | 0x64df730 | 0x1680e60 | panic |
| 0x1681e53 | 0x64df6b8 | 0x1680e80 | panic_fmt |
| 0x1680e6c | 0x64df6b8 | 0x1680e80 | panic_fmt |

The first helper moves the Location to rdx and passes the 43-byte
message at 0x46e992 to panic. That function computes 2*len+1 in rsi.
The second helper passes 67 directly for the 33-byte message at
0x46eb80. Both LEAs and all 76 message bytes agree. The latter path
bypasses panic and converges at panic_fmt.

## Linked comparison

Each row includes the eight previous readers and four core functions
(25, 25, 18 and 44 bytes respectively), all complete target FDEs.
Raw bytes only, no masks or binary patches. Remaining differences are
confined to RIP-relative indirect call operands. The layouts are
alternatives and cannot be summed.

| GOT base | Equal / 2407 | Additional exact instruction or body |
| --- | --- | --- |
| 0x64e6c38 | 2388 | baseline reader layout |
| 0x64df820 | 2385 | reader unwrap call |
| 0x64df830 | 2385 | reader overflow call |
| 0x64df710 | 2386 | unwrap_failed |
| 0x64df690 | 2386 | overflow and panic together |
| 0x64e1f00 | 2382 | panic_fmt, final relocation differs |

In the last layout all 44 bytes agree yet 0x1680ea6 calls through
0x64e1f30 with GLOB_DAT rust_begin_unwind versus target RELATIVE
0x5c826c0. This is an explicit negative control for destination identity.
Shifted slots and shifted message pointers also fail. offline.log gives
complete bytes, offsets, relocations, hashes and two-build checks.

## Reproduce and limits

From root with work/ present on Linux x86-64, Python 3.12, Capstone,
GNU readelf, rustc 1.95.0, bundled LLD, libcore and libstd. Direct
rustc with wire-locations flags and sources. Rust dependency archives
retain upstream licenses and are not redistributed. An initial link
without --exclude-libs=ALL retained unrelated exports with unresolved
memcpy and arithmetic helpers. Hiding archive exports permits section
GC. No executable is run. No new behavioral or source-build claim.

    d=research/work-items/RE-005-node115-bincode-fork-cross-cgu-reloc-placements/wire-core-link
    python3 -B "$d/core_link.py" >work/core-link.log
    cmp "$d/offline.log" work/core-link.log
    (cd "$d" && sha256sum -c MANIFEST.sha256)

No registration or gate requested. Joint GOT spacing, one path addend,
unwind metadata and whole-ELF identity remain open. Next test whether
the static standard library supplies the final destination at 0x5c826c0.
