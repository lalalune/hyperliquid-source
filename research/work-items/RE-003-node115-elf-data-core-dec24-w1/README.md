# RE-003 #3929 · Data that registered functions own, from offline builds, wave 1

- **Component**: whole-ELF data coverage. Every window has the owner of the function that refers to it
- **Target**: Linux x86-64 `hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Question**: which uncovered `.rodata`, `.data.rel.ro` and `.gcc_except_table` bytes of registered functions does an
  offline build without registry dependencies give?
- **Toolchain**: rustc/cargo 1.95.0 (59807616e 2026-04-14), `--target x86_64-unknown-linux-gnu`; `opt-level = 3`,
  `overflow-checks`, `lto = "thin"` from the profile of each harness
- **Static only**: the node is parsed. Harness crates are compiled, never linked or run.
- **Claim status**: observation. No `.text` credit and no acceptance gate is requested.

## Result

3,070 records in 3,044 windows, 131,897 bytes; 64,318 bytes belong to first-party functions.

| Kind | Records | Bytes | Source of the bytes |
|---|---:|---:|---|
| Exception tables (`.gcc_except_table`) | 1,510 | 90,315 | as compiled |
| Jump tables (`.rodata`) | 160 | 15,416 | case offsets compiled, **cells placed** |
| Entries of mergeable sections (`.rodata`) | 207 | 2,994 | as compiled |
| Complete data sections (`.rodata`, `.data.rel.ro`) | 1,193 | 23,172 | as compiled; 1,568 B are pointer slots recorded as relocations |

| Harness | Units | Objects | Functions bound | Records | Bytes |
|---|---:|---:|---:|---:|---:|
| `RE-002-node115-deps-wave-deployments` | - | 77 | 32,697 | 383 | 23,588 |
| `RE-002-node115-elf-json-struct-readers` | - | 87 | 4,081 | 152 | 3,902 |
| `RE-001-node115-foundation-small-map-json-wave4` | - | 48 | 5,238 | 36 | 3,362 |
| `RE-010-alt-action-serializers/harness` | - | 495 | 6,790 | 237 | 3,145 |
| `RE-010-i3919-exchange-state-readers/harness` | - | 78 | 46,509 | 966 | 37,491 |
| `RE-008-alt-token-info-decoders/harness` | - | 51 | 52,846 | 502 | 22,985 |
| `RE-001-node115-foundation-l1-map-serde-visitors/harness` | - | 324 | 55,077 | 481 | 17,897 |
| `RE-002-node115-rayon-bridge-jobs` | - | 53 | 2,847 | 189 | 9,965 |
| `RE-002-node115-vendored-p16-json-readers` | - | 92 | 5,179 | 62 | 3,274 |
| `RE-001-node115-alt-vote-ordering` | - | 27 | 1,535 | 62 | 6,288 |

A range that several harnesses give is counted once, for the first. [summary.json](summary.json) has the bytes per owner.

**Placed cells are not a link of our objects.** A jump-table cell is `function + case offset - table`. The case offsets
are compiled. The function address is that of its registered window, and the table address is read from the `lea` of
the node function. The 15,416 bytes of jump tables therefore show equal case offsets, cell count and cell order, not
equal placement. The registry counts them as raw-equal, like the switch tables already on main
(owner decision of 2026-12-17 in #3929). `source_kind` names the placement, and `records.tsv` keeps the case offsets.

An earlier draft of this packet held 12,300 exception tables (561,684 B).
[elf-layout-data w1](../RE-002-i11364-elf-layout-data-w1-lsda/README.md) registered all but 128 of them first, so the
draft was dropped and only ranges that no other shard covers are taken here.

## Method

[harnesses.tsv](harnesses.tsv) lists existing harness crates of this repository. No `Cargo.lock` has a `registry+` entry.
[rebuild.py](rebuild.py) builds each one twice, each time with a new empty `CARGO_HOME` and target directory, and requires
the same object digests ([builds.tsv](builds.tsv)). All builds go through the link `/tmp/node115-elf-data-core`, because
cargo hashes the checkout path into crate names and rustc orders codegen units by name.

[match.py](match.py) binds a compiled function to a registered window by its code only: same extent, equal bytes outside
relocation fields (at least eight), only relaxations that the psABI allows, and every direct call or jump field
(`E8`/`E9`) of the node reaching an FDE start, the PLT or the function itself. Its data is compared afterwards:

- **exception table**: at the address in the node's FDE. Tables with a type entry that names a symbol are left out.
- **jump table**: a complete input section whose cells are all `R_X86_64_PC32` against the function.
- **mergeable entry**: the referenced entry only, because the linker merges and moves entries.
- **data section**: the complete input section. Each pointer word must be an `R_X86_64_RELATIVE` slot of the node. Its
  target must be a function with equal code outside relocation fields, or a data section that is equal in the same way.

## Limits

- Several functions can have the same code and data. The data is right for each, but the binding does not tell which
  source instance the node had.
- A literal or data section can have more than one user. Its owner here is the function through which it was found.
- Pointer targets that are functions are compared by code outside relocation fields, not by name.
- `native-libraries` rows come from C objects that the build scripts of vendored crates compile with the system GCC
  (13.3.0-6ubuntu2~24.04.1). They depend on that compiler, not only on rustc.
- Alignment gaps are not registered.

## Reproduce

```sh
p=research/work-items/RE-003-node115-elf-data-core-dec24-w1
python3 -B $p/verify.py --self-test            # no compiler needed
python3 -B $p/verify.py --self-test --rebuild  # builds every harness twice
python3 -m unittest tests.test_elf_data_core_dec24_w1_115 -v
```

[offline.log](offline.log) has the output of `rebuild.py` for every harness (two clean builds each), and then of
`verify.py --self-test --built`, which compares every record with those build results without compiling again.

`RE-001-node115-state-json-readers/harness` is left out: its two clean builds gave different objects.
