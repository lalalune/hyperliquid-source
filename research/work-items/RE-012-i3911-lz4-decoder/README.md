# RE-012 #3911 | Which codegen partition recovers the bounded LZ4 decoder?

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
First built at f797e81e53, rebuilt at b2524c87ba. Allocator placement reference 3fc756412f. Static ELF comparison only. No compiled probes or
captured programs were executed.

## Evidence

The RPC poll's indirect call at ELF VA 0x5ab57d5 has bytes
`ff15b51fa300`. The slot at 0x64e7790 resolves to 0x477f8c0. The FDE
covers [0x477f8c0,0x4780322). This is a first-party adapter over a
licensed dependency. The [existing Rust reconstruction](../RE-012-i3911-lz4-error-and-limited-display/src/main.rs)
reads the little-endian size, compares it with the caller's limit and
decodes the remaining bytes. The native comparison against 3 at +0x19
branches on unsigned below-or-equal. The limit branch at +0x3c uses
unsigned below after comparing the limit with the zero-extended prefix.
The equality case continues and the zero-size path skips calloc.
The short-input conversion, decode failure and above-limit message
lead to distinct helpers at 0x4775f10, 0x477e770 and 0x4775b40.

A single-unit build of the same source with the compressor added finds
the shared sink call but loses a repeated sink.rs 184,21 site and
slice/index.rs 1031,55. Here the encoder and decoder
share a unit and the definition of slice copy_within stays in another.
The final links retain both sites, the addition check at
decompress_safe.rs 196,31, memmove at +0xfb and the call at +0x3ce
to 0x477e5c0. The 16-byte LSDA range beginning at +0x3c3 leads to
+0xa2f. All eleven rows, the raw LSDA table and the CFI bytes agree.

## Implementation and comparison

The [build](build.sh) reuses the error probe's manifest, lock and
unmodified decoder. Each main also takes the address of compress_prepend_size.
Address roots for standard slice sort_unstable instantiations vary the
compiler partition. They are build controls only. There is no evidence
the original crate used these sort instantiations or these unit counts.
The [saved object census and link comparisons](records.json) identify
the units from defined function symbols, excluding undefined references.

| Sort roots | Units | Decoder / sink / copy_within unit | Bytes | Raw equal | Fixed equal |
| --- | ---: | --- | ---: | ---: | ---: |
| u64, u32 | 2 | 1 / 0 / 0 | 2618 | unequal extent | — |
| also usize | 2 | 0 / 0 / 1 | 2658 | 2476 | 2474/2474 |
| also u128 | 3 | 1 / 1 / 2 | 2658 | 2481 | 2474/2474 |

Two fresh trees reproduce each result. Keeping all four sort roots,
[allocator.sh](allocator.sh) changes the features of the same locked
tikv-jemallocator 0.6.0 to enable stats and profiling. With a 57-bit
virtual address setting, 2,478 bytes of the linked decoder match raw.
At 48 bits, 2,479 match raw. Both match all 2,474 fixed bytes. Only
the 48-bit build is selected because it recovers both allocator helpers. Over one complete FDE there are zero raw
matches, one relocation-qualified match and zero unmatched bodies.
No credit for alternate links, helper bodies, caller or dependency
twins. [rebuilt.bin](rebuilt.bin) is the unchanged linked function.

[compare.py](compare.py) reads .rela.text from each link. It checks all
46 four-byte fields against independently decoded operands in both
images, including 25 PC32, five PLT32 and 16 GOTPCREL. The linked
symbol and recorded addend determine local addresses, including
section-relative addends. It checks GOT referents and follows the
resume stub in both images. All 38 distinct destinations correspond
one-to-one. The comparison checks three constants including the
encoded limit template and all 19 source references by path suffix,
line and column. Full build paths differ. For each positive link it
also re-encodes the observed target edges from the saved bindings
and checks that changing one bit in each byte separately, truncating,
extending or rotating the target fails. This sensitivity test uses
observed destinations and does not independently predict layout.

## Following the allocator edges in the same image

The unprofiled three-unit link reproduces 14 of the 16 Rust and native
helpers outside their own fields. Its calloc and sdallocx extents are
3,751 and 152 bytes. Enabling stats and profiling at 57 bits gives
7,890 and 165. The remaining 16-byte gap is in calloc. At ELF VA
0x6356146 (+0x846) the target shifts R12 by 26 and masks RBP with
0xffffffffc0000000. The 57-bit build uses 23 and 0xfffffffff8000000.
At +0x880 the target extracts a pointer with a left shift and arithmetic
right shift by 16. The 57-bit control reads a separate word at +8.
These differences occur outside relocation fields. A 48-bit setting
reproduces both sequences and the entire body. This identifies a
working jemalloc configuration, without establishing the build host CPU.

| Profiled 48-bit link | Raw equal | Outside fields | Verified fields | After placement |
| --- | ---: | ---: | ---: | ---: |
| 0x6355900 calloc | 7699/7906 | 7230/7230 | 169 | 7906/7906 |
| 0x635de30 sdallocx | 157/165 | 149/149 | 4 | 165/165 |

Both helpers have matching FDE extents and CFI and no LSDA. The checker
uses the [independent RE-002 placements](../RE-002-node115-jemalloc-source-link/)
for the same locked tikv-jemalloc-sys 0.6.1 archive. It binds the fields
in the decoder link to those records by offset, relocation kind, symbol
or local section function, and addend. It checks the linked displacement
against each symbol or resolved import before placing it. For the two
relaxed GOTTPOFF loads it checks the signed immediate from the linked
PT_TLS extent and symbol offset, then uses RE-002's −4264. It leaves
the compiler and linker instruction bytes unchanged. All 173 single-field
mutations fail. The records store offset, kind, label, linked symbol or
PLT address (TLS symbol offset for kind 22), independent target address
or thread offset, and addend. Neither dependency earns another window.

## Reproduce

Run from repository root with cached locked dependencies on Linux
x86-64, Ubuntu GCC 13.3.0-6ubuntu2~24.04.1, rustc 1.95.0 (59807616e), LLVM 22.1.2, Python 3.12.3,
pyelftools 0.33 and Capstone 5.0.7. The release profile uses ThinLTO,
optimization level 3 and overflow checks. Supply a new one-level
directory below work to preserve path dependencies.

```bash
p=research/work-items/RE-012-i3911-lz4-decoder
d=work/decoder-check
(cd "$p" && sha256sum -c MANIFEST.sha256)
JEMALLOC_SYS_WITH_LG_VADDR=57 bash "$p/build.sh" "$d"
bash "$p/allocator.sh" "$d"
python3 -B "$p/compare.py" "$d" >"$d/replay.log"
cmp "$p/offline.log" "$d/replay.log"
```

For registration, pass `--register` to the last Python command and run
`make catalogue` after staging the packet. The writer uses the channel
forwarder packet's overlap check and the first-party transport shard.

## Results and limitations

The [offline log](offline.log) includes the immediate helper comparison.
All 16 named Rust or allocator destinations agree outside their own
link fields. This includes format_err and Error::msg, which were shorter
in the two-unit link. Imported memmove and memset are checked by name.
The decoder has no identified direct vtable operand. Transitive Rust
helper fields, error vtables, CIE and whole-image layout, runtime
behavior and actual crate boundaries remain open. No identity gate
change. Next combine the decoder with the RPC caller probe, whose
current decode_block has a different extent and different error path.
