# RE-001 #3929 · ICU data reached by URL Host::parse

Node #115 Linux x86-64
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation, vendored-crates. Discovery base fe2c24cc17. Which named
Unicode tables account for the 114,213 bytes identified in the
[URL source link](../RE-002-node115-url-source-link/README.md)?

## Observations

The 15 child objects fill [0x624a10, 0x640835) without gaps. All
114,213 bytes compare raw equal. VAs are file offsets for these
.rodata inputs. [Records](records.json) contain raw LEAs, fields,
parent addresses, slot offsets, child VAs, source literal indexes,
hashes and lengths. [Compiled data](compiled.bin) follows VA order.

| ICU 1.5.1 macro | Parser LEA | Descriptor | Child VA and count × width |
| --- | --- | --- | --- |
| normalizer_nfd_v1 | 0x5d0c004 | 0x6460818 | 0x624a10 1680×2, 0x625730 5855×4 |
| normalizer_uts46d_v1 | 0x5d0bfe9 | 0x6460860 | 0x62b2ac 3112×2, 0x62cafc 8756×4 |
| normalizer_nfdex_v1 | 0x5d0c01f | 0x64608b0 | 0x6353cc 778×2, 0x6359e0 165×3 |
| normalizer_nfkdex_v1 | 0x5d0bfc2 | 0x64608e0 | 0x635bcf 2439×2, 0x636edd 266×3 |
| normalizer_comp_v1 | 0x5d0c04c | 0x6460910 | 0x6371fb 2545×2 |
| props_gc_v1 | 0x5d0c05b | 0x6460928 | 0x6385dd 3455×2, 0x63a0db 10086×1 |
| props_bc_v1 | 0x5d0c06a | 0x6460970 | 0x63c841 2482×2, 0x63dba5 4508×1 |
| props_jt_v1 | 0x5d0c079 | 0x64609b8 | 0x63ed41 1668×2, 0x63fa49 3564×1 |

The [replay](replay.py) checks the registered 2,115-byte FDE at
0x5d0bf20 against the linked code and the new unlinked Host::parse
section against the URL packet's unlinked hash. Require agreement
outside four-byte code relocations. Decode the PC32 LEAs with addend
-4 into the descriptor range. Each operand selects an object in the
compiled IDNA units via the probe's symbol definitions. At slot 0
and, where present, +24 the object has an absolute 64-bit relocation
to a complete relocation-free .rodata section. Read the corresponding
ELF RELATIVE addend as its target VA. Only the .rodata arrays receive
credit. Descriptors and dynamic relocations supply xrefs only.

The raw bytes must agree in the locked ICU macro, compiled child
section and captured ELF. Search the normalizer macros and three
property macros for unique byte literals, retaining each name and
zero-based literal index. The counts from the compiled descriptors
imply element widths of 1, 2, 3 or 4. In particular, assuming uniform
four-byte data entries would overrun both sets of three-byte entries
and all three property arrays. The two one-byte shifts fail for every
input. Mutating the first, middle and last bytes separately identifies
exactly the modified positions.

## Reproduce

Linux x86-64, rustc/cargo 1.95.0 (59807616e), Capstone 5.0.7 and
Python 3.12.3. Use the repository root and the standard Cargo cache.
The URL packet pins the 2.5.4 probe with ThinLTO and overflow checks.
Its compile script preserves intermediates and remaps URL and
percent-encoding paths. See the [ICU license](../RE-002-node115-url-source-link/ICU-LICENSE).
Registration uses --register and make catalogue. No captured execution.

```sh
p=research/work-items/RE-001-node115-icu-rodata
url=research/work-items/RE-002-node115-url-source-link
cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path "$url/probe/Cargo.toml"
for out in work/icu-a work/icu-b; do
  CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR="$PWD/$out" bash "$url/compile.sh"
  python3 -B "$p/replay.py" "$out" > "$out/compare.log"
  cmp "$p/offline.log" "$out/compare.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
make catalogue-check
```

The [offline log](offline.log) covers a data comparison only. The
historical linker, downstream lookup behavior, callees and other
data remain open. No gate change. Next trace ICU normalization data
used outside this host parser.
