# RE-002 #11364 elf-layout-data w8: `.shstrtab` (and `.comment`) from a rustc 1.95.0 probe build

- Component ID: `foundation`
- Target release and full SHA-256: Linux x86-64 `hl-node` #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation. Part of #11364. No gate is requested. The node is parsed as data and never run,
  and neither is the probe binary.
- Scope included: the complete 323-byte `.shstrtab`, registered in
  [elf-layout-data-w8-shstrtab.json](../../data-windows/elf-layout-data-w8-shstrtab.json). The complete
  209-byte `.comment` is reproduced too, but it is recorded here only and not registered (see below).
- Scope excluded: section contents other than these two, section addresses and sizes, and any whole-ELF claim.

## Result

| Section | File offset in node | Bytes | Probe build | Registered |
|---|---:|---:|---|---|
| `.shstrtab` | `0x64fcee0` | 323 | raw-equal | yes, 323 B |
| `.comment` | `0x64fce08` | 209 | raw-equal | no |

The probe's 33 section headers have the same names in the same order as node #115's. The list runs from
`.interp` through `.gcc_except_table` (before `.rodata`), `.tdata`/`.tbss`, `.got.plt` inside RELRO, then
`.relro_padding`, `.tm_clone_table`, `.data`, `.bss`, `.comment` and `.shstrtab`. LLD writes the names in
output-section order, so `.shstrtab` follows from that order.

`.comment` is not registered because both non-allocated sections have VA 0.
`tools/byte_progress.py` keeps one VA interval list per target, so the two windows would overlap at
`[0,209)`. `.shstrtab` is the larger of the two.

## Method

[probe.rs](probe.rs) is a small independently written program (MIT). It is built by
[build.py](build.py) with plain `rustc +1.95.0 -C opt-level=3 -C codegen-units=1 -C strip=symbols
-C link-arg=-Wl,-u,__popcountdi2`. That is rustc's default x86-64 Linux link: `cc` with the bundled
rust-lld 22.1.2 (`1cb4e3833c19…`), the Ubuntu GCC 13.3 CRT objects and the system glibc. The probe
supplies just the section kinds the node has. One unwinding function in the first codegen unit puts
`.gcc_except_table` ahead of `.rodata`, which matches
[RE-002-i11391-hl-node-link-layout](../RE-002-i11391-hl-node-link-layout/README.md). It also has
initialized and zeroed thread-locals (`.tdata`, `.tbss`). `-u __popcountdi2` selects the compiler-builtins
member with the `clang version 22.1.0-rc2` stamp
([RE-001-i11391-r6w11-clang-stamp-origin](../RE-001-i11391-r6w11-clang-stamp-origin/README.md)).
`strip=symbols` removes `.symtab`/`.strtab`, as in the node. The build reads nothing from node #115.
[source.bin](source.bin) is the probe's `.comment` (offset 0, 209 B) followed by its `.shstrtab`
(offset 209, 323 B).

This independently confirms the `.shstrtab` and `.comment` equality that #11391 recorded from full
`src/hl-node` builds. Here a 40-line program is enough, and the bytes are registered.

## Negative controls (`build.py --self-test`)

1. Without `-u __popcountdi2`, `.comment` loses the clang stamp and differs.
2. Without `strip=symbols`, `.shstrtab` gains `.symtab`/`.strtab` and differs.
3. A flipped byte in either extracted section fails its target digest.

## Verification

Offline, from the repository root, with rustc +1.95.0 (59807616e), its bundled rust-lld 22.1.2,
GCC 13.3.0 (Ubuntu 24.04) and pyelftools-free Python 3.12:

```sh
w=research/work-items/RE-002-i11364-elf-layout-data-w8-comment-shstrtab
python3 -B $w/build.py --compare work/w8-a.bin
python3 -B $w/build.py --compare work/w8-b.bin
cmp work/w8-a.bin work/w8-b.bin && cmp work/w8-a.bin $w/source.bin
python3 -B $w/build.py --self-test
(cd $w && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) records both builds (equal), the comparison (2/2 raw-equal) and the self-test.

While preparing this packet, a rust-lld link reproduced the all-zero `.got` (7,584 slots), `.init_array`
(168) and `.fini_array` (1). Those sections are not registered: every slot in them is a dynamic relocation,
and `tools/byte_progress.py` refuses data windows with no non-relocation byte, and `GLOB_DAT`/`TPOFF64`
slots too.
