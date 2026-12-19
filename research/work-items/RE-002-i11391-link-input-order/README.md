# RE-002 / #11391: why `.gcc_except_table` precedes `.rodata` in node #115 (rust-lld input order)

- Component ID: `foundation` (build provenance; link layout, follow-up to
  `RE-002-i11391-link-layout`).
- Target: Linux x86-64 node #115, 105,896,032 bytes, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `origin/main` `3e9acc25d9`.
- Claim status: observation (159 controlled relinks of one set of objects, plus
  #115 unwind data) and a scoped inference (the #115 order follows from its first Rust
  object, with no extra linker option). No byte window, coverage or gate is added.
- Question (next question of `RE-002-i11391-link-layout`): which input order or linker
  option puts `.gcc_except_table` before `.rodata` with rust-lld 22.1.2?
- Answer: the input order does. Without a linker script, rust-lld emits these two
  read-only sections in the order their first input sections appear. rustc passes
  the post-ThinLTO Rust objects sorted by file name, so the first Rust object decides.
  If its first `.rodata*` or `.gcc_except_table*` section is an exception table, the
  output has `.gcc_except_table` first. In #115 the first LSDA belongs to the first
  Rust function. Relinking the harness with an exception-table-first object at the
  front reproduces the #115 order. The link then equals #115 in 20 of the 22 compared
  link properties, up from 16. The other two are `.comment` and section alignments,
  and both are already explained.

## Reproduce

From the repository root, offline, rustc/cargo 1.95.0 (bundled `rust-lld` 22.1.2,
linking through `cc`), Python 3.12:

```sh
p=research/work-items/RE-002-i11391-link-input-order
bash $p/order_build.sh                                 # work/i11391-order (about 2 min)
python3 -B $p/order_relink.py                          # 159 relinks, checks input-order.json
OUT=$PWD/work/i11391-order2 bash $p/order_build.sh     # second, independent build
python3 -B $p/verify.py                                # #115 facts, both roots, manifest
```

`order_build.sh` builds `RE-002-node115-deps-wave-requests` with the inferred profile:
thin LTO, 16 codegen units, opt-level 3, overflow checks and `strip = "symbols"`. For
the final crate it adds `-C save-temps --print link-args`, so the 156 post-ThinLTO
objects stay on disk and the exact linker command is logged. `order_relink.py` re-runs
that command with only the order of the Rust objects and the output path changed. It
reads section headers only, and no linked program is executed. Relinking in the
original order is byte-identical to Cargo's executable and is deterministic. The
second build root gives the identical `input-order.json`.

## Evidence

### #115 (pinned binary, `verify.py` step 1)

| Observation | Value |
| --- | --- |
| Section table and memory order | `[11] .gcc_except_table` `0x16c2c0` (2,900,276 B), then `[12] .rodata` `0x430400` |
| First LSDA | `0x16c2c0`, the section start, used by the FDE at `0x14193f0` |
| First `.text` FDEs | `0x1419300..0x1419326` (`_start` from `Scrt1.o`, no LSDA), then `0x14193f0` |
| Next LSDAs | `0x16c2dc`, `0x16c300`, `0x16c31c`, `0x16c340`, `0x16c364`, `0x16c380`, `0x16c3a4` for `0x1419620`, `0x14196d0`, `0x1419900`, `0x14199b0`, `0x1419a60`, `0x1419c90`, `0x1419d40` |

`0x14193f0` and its neighbours are registered `abci` windows: the ABCI snapshot
BLAKE3 leaf constructors and state-root leaf writers bound in round 2. So the first
input exception table of the whole #115 link comes from the first Rust object, and
the CRT objects before it contribute none. LSDA order mostly follows `.text` order:
52,682 FDEs have an LSDA, and 1,901 adjacent pairs are out of order.

### Harness relinks (`input-order.json`)

| Fact | Value |
| --- | --- |
| Rust objects in the link | 156, contiguous in the command and sorted by file name (`addr2line cgu.0`, `adler2 cgu.0`, `alloc cgu.0`, `alt_u256 cgu.0`, ...) |
| Objects with a `.rodata*` or `.gcc_except_table*` section | 50: the first such section is `.gcc_except_table*` in 24 and `.rodata*` in 26 |
| Original link | `addr2line cgu.0` comes first and starts with `.rodata.str1.1`, so the output has `.rodata` before `.gcc_except_table` |
| Sweep | each of the 156 objects moved to the front in turn: **156/156** links follow the rule (24 give `.gcc_except_table` first, 132 `.rodata` first) |

The rule tested: take the Rust objects in link order, find the first one that has a
`.rodata*` or `.gcc_except_table*` section, and look at which of the two comes first
in its section header table. That kind of section comes first in the output. The
106 objects with neither section never decide: the next object does. The CRT objects
before the Rust objects never decided either, although `Scrt1.o` has a 4-byte
`.rodata.cst4`.

Layout against #115 (`link_compare.layout` of `RE-002-i11391-link-layout`):

| Link | Fields equal to #115 (of 22) | Differ |
| --- | ---: | --- |
| original order | 16 | `alloc_section_order`, `section_names`, `segment_sections`, `shstrtab_sha256`, `comment`, `section_align` |
| `alloc cgu.0` moved first | 20 | `comment` (no clang stamp; the harness does not link `popcountdi2.o`), `section_align` (`.text` 16 vs 256, `.rodata` 64 vs 128, `.data.rel.ro`/`.data` 8 vs 32, `.bss` 8 vs 64, `.tbss` 8 vs 16) |

Moving one object changes all four order-dependent fields together, and changes
nothing else.

## Inference and limitations

- No linker option or script is needed to explain the #115 order. The default rustc
  1.95.0 link with rust-lld 22.1.2 gives `.gcc_except_table` first whenever the first
  Rust object starts with an exception table. In #115 that object holds `0x14193f0`,
  whose LSDA is the first one in the section. This is consistent with the rule but
  does not prove it for #115: we cannot see that object's section header order. An
  object with a live `.rodata*` section before its first exception table would give
  the other order.
- The rule as tested ignores section liveness under `--gc-sections`. No case in the
  sweep needed liveness to explain it.
- The sorting fits #115 as well. The first Rust code in #115 is ABCI code, and
  rustc names post-ThinLTO objects `<crate>-<hash>.<crate>.<hash>-cgu.N`, so the
  crate that sorts first leads the link. Which first-party crate that is cannot be
  read from #115, because it carries no symbols.
- Remaining link-level differences: section alignments are the maximum over the input
  sections, so they depend on what #115 links, not on a setting. The clang `.comment`
  stamp comes from compiler-builtins `popcountdi2.o`
  (`RE-001-i11391-r6w11-clang-stamp-origin`).

Next question: do the #115 output alignments (`.text` 256, `.rodata` 128, `.data` 32,
`.bss` 64) each come from a single identifiable input section, such as a
`#[repr(align)]` type or a jemalloc or RocksDB object?
