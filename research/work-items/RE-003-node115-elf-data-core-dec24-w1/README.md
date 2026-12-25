# RE-003 #3929 · Data that registered functions own, from offline builds

- **Component**: whole-ELF data coverage. Every window has the owner of the function that refers to it
- **Target**: Linux x86-64 `hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Question**: which uncovered `.rodata`, `.data.rel.ro` and `.gcc_except_table` bytes of registered functions does an
  offline build without registry dependencies give?
- **Toolchain**: rustc/cargo 1.95.0 (59807616e 2026-04-14), `--target x86_64-unknown-linux-gnu`; `opt-level = 3`,
  `overflow-checks`, `lto = "thin"` from the profile of each harness
- **Static only**: the node is parsed. Harness crates are compiled, never linked or run.
- **Claim status**: observation. No `.text` credit and no acceptance gate is requested.

## Result

7,790 records in 7,623 windows, 484,547 bytes; 229,231 bytes belong to first-party functions.

| Kind | Records | Bytes | Source of the bytes |
|---|---:|---:|---|
| Exception tables (`.gcc_except_table`) | 3,866 | 260,658 | as compiled |
| Jump tables (`.rodata`) | 526 | 157,116 | case offsets compiled, **cells placed** |
| Entries of mergeable sections (`.rodata`) | 300 | 4,530 | as compiled |
| Complete data sections (`.rodata`, `.data.rel.ro`) | 3,098 | 62,243 | as compiled; 6,216 B are pointer slots recorded as relocations |

| Harness | Units | Objects | Functions bound | Records | Bytes |
|---|---:|---:|---:|---:|---:|
| `RE-002-node115-deps-wave-deployments` | - | 77 | 32,697 | 383 | 23,588 |
| `RE-002-node115-elf-json-struct-readers` | - | 87 | 4,081 | 152 | 3,902 |
| `RE-001-node115-foundation-small-map-json-wave4` | - | 48 | 5,238 | 36 | 3,362 |
| `RE-010-alt-action-serializers/harness` | - | 495 | 6,790 | 237 | 3,145 |
| `RE-010-i3919-exchange-state-readers/harness` | - | 78 | 46,509 | 978 | 49,371 |
| `RE-008-alt-token-info-decoders/harness` | - | 51 | 52,846 | 529 | 55,221 |
| `RE-001-node115-foundation-l1-map-serde-visitors/harness` | - | 324 | 55,077 | 489 | 25,673 |
| `RE-002-node115-rayon-bridge-jobs` | - | 53 | 2,847 | 189 | 9,965 |
| `RE-002-node115-vendored-p16-json-readers` | - | 92 | 5,179 | 62 | 3,274 |
| `RE-001-node115-alt-vote-ordering` | - | 27 | 1,535 | 62 | 6,288 |
| `RE-005-node115-vote-msgpack-serializers/third` | - | 264 | 4,732 | 150 | 7,271 |
| `RE-008-alt-state-type-decoders/harness/evm` | - | 45 | 41,877 | 242 | 6,722 |
| `RE-002-node115-alloc-p03-unit-splits` | - | 225 | 8,680 | 144 | 7,208 |
| `RE-001-node115-bytes-visit-seq-perpmeta/harness` | - | 51 | 51,887 | 72 | 9,379 |
| `RE-001-node115-alt-vote-clones` | - | 220 | 3,889 | 40 | 4,541 |
| `RE-008-alt-state-type-decoders/harness/artifacts` | - | 53 | 2,981 | 153 | 4,203 |
| `RE-002-node115-deps-wave-join-owners` | - | 41 | 2,531 | 77 | 4,128 |
| `RE-008-alt-state-type-decoders/harness/state` | - | 70 | 38,048 | 125 | 5,018 |
| `RE-002-node115-btree-owned-values` | - | 266 | 4,269 | 77 | 3,626 |
| `RE-001-node115-p06-l1map-readers/harness` | - | 246 | 39,420 | 68 | 2,780 |
| `RE-001-node115-state-rmp-readers/harness` | - | 252 | 53,299 | 61 | 16,718 |
| `RE-008-node115-vendored-p02-decoders/harness` | - | 241 | 53,804 | 217 | 17,225 |
| `RE-010-alt-action-deserializers/harness` | - | 437 | 45,252 | 42 | 4,348 |
| `RE-001-node115-state-json-readers/harness` | - | 256 | 17,823 | 132 | 6,211 |
| `RE-008-alt-user-state-rows/harness` | - | 51 | 52,817 | 0 | 0 |
| `RE-008-alt-userdata-reader-p02/harness` | - | 236 | 49,162 | 6 | 6,279 |
| `RE-008-alt-pair-contexts/harness` | - | 51 | 52,144 | 84 | 15,940 |
| `RE-008-node115-p02-px-level-pairs/harness` | - | 323 | 55,015 | 20 | 6,497 |
| `RE-008-node115-container-instances/harness` | - | 67 | 45,807 | 14 | 6,700 |
| `RE-001-node115-l1map-hinted-rows/harness` | - | 51 | 51,644 | 42 | 1,007 |
| `RE-002-node115-contract-address-overlay-reader/harness` | - | 53 | 21,472 | 8 | 2,294 |
| `RE-001-i3928-heartbeat-jailing-config-decode/harness` | - | 51 | 51,834 | 8 | 2,071 |
| `RE-007-node115-serde-field-visitors-2/harness` | - | 1 | 32 | 11 | 1,488 |
| `RE-002-node115-deps-wave-tasks` | - | 95 | 3,134 | 21 | 757 |
| `RE-001-node115-foundation-p07-seqmap-rmp-readers/harness` | - | 241 | 52,872 | 0 | 0 |
| `RE-008-node115-serde-json-newtype-variant/harness` | - | 331 | 2,993 | 32 | 504 |
| `RE-010-node115-signature-tracker-json/harness` | - | 271 | 12,941 | 4 | 236 |
| `RE-001-node115-vendored-p05-json-access/harness` | - | 256 | 18,149 | 28 | 730 |
| `RE-001-node115-foundation-small-map-json-wave2` | - | 103 | 6,249 | 6 | 792 |
| `RE-005-i3912-indexmap-clones/harness` | - | 72 | 4,899 | 0 | 0 |
| `RE-001-node115-alloc-l1map-set-clone-subtree/probe` | - | 223 | 3,100 | 0 | 0 |
| `RE-002-node115-vendored-p05-content-rows` | - | 78 | 32,700 | 54 | 2,601 |
| `RE-002-node115-trading-state-encoders/harness` | - | 280 | 7,353 | 263 | 1,309 |
| `RE-002-node115-vendored-p20-rmp-containers` | - | 202 | 5,154 | 3 | 48 |
| `RE-001-node115-state-type-drop-glue/harness` | - | 63 | 8,507 | 7 | 196 |
| `RE-015-node115-info-api-identity-batch-11/harness` | - | 294 | 2,276 | 12 | 1,875 |
| `RE-002-node115-serde-family-b/harness` | 16@second,content | 134 | 17,515 | 840 | 44,900 |
| `RE-010-alt-action-serializers/harness` | 3@separate-unit,inline-maps | 293 | 4,953 | 77 | 6,803 |
| `RE-002-node115-serde-family-b/harness` | 16@rmp,content | 134 | 53,104 | 177 | 10,006 |
| `RE-010-alt-action-serializers/harness` | 7@inline-maps | 370 | 6,377 | 68 | 1,613 |
| `RE-002-node115-elf-json-struct-readers` | -@second | 87 | 3,589 | 88 | 5,200 |
| `RE-002-node115-deps-wave-alloy-serde` | 8@pack-slice,pack-read,json-str,json-slice,json-value,encode,wrapped | 260 | 32,275 | 132 | 2,384 |
| `RE-002-node115-deps-wave-tasks` | 1@blocks | 38 | 2,325 | 49 | 751 |
| `RE-010-alt-action-serializers/harness` | 4@inline-maps | 311 | 5,676 | 3 | 63 |
| `RE-010-alt-trading-state-json-decoders/harness` | -@alt_trading_json_decode/second | 252 | 15,274 | 45 | 2,724 |
| `RE-002-node115-serde-family-b/harness` | 16@json,content | 134 | 17,587 | 25 | 1,227 |
| `RE-010-alt-action-serializers/harness` | 4@separate-unit | 311 | 6,330 | 2 | 40 |
| `RE-010-i3919-exchange-state-readers/harness` | 10@no-default,rmp,json,book,exchange,fam_a_decode/sizes,walk-lo | 123 | 50,618 | 161 | 16,510 |
| `RE-010-i3919-exchange-state-readers/harness` | 16@no-default,rmp,json,book,exchange,fam_a_decode/sizes,second,walk-hi | 150 | 52,097 | 165 | 10,675 |
| `RE-008-alt-state-type-decoders/harness/state` | -@json,vote-rows | 70 | 10,506 | 54 | 2,900 |
| `RE-008-alt-state-type-decoders/harness/state` | -@full | 70 | 52,553 | 11 | 2,094 |
| `RE-008-alt-state-type-decoders/harness/state` | -@json,io-drop-value | 70 | 8,246 | 17 | 1,040 |
| `RE-002-node115-deps-wave-tasks` | 1@tokio=2 | 39 | 2,670 | 142 | 7,590 |
| `RE-010-i3919-exchange-state-readers/harness` | 3@no-default,rmp,book,exchange,fam_a_decode/sizes,walk-hi,plain | 66 | 45,277 | 73 | 6,514 |
| `RE-001-node115-foundation-small-map-json-wave4` | 4@drop_by_reference | 48 | 5,251 | 67 | 7,105 |
| `RE-002-node115-deps-wave-tasks` | 1@blocks,tokio=16 | 53 | 2,777 | 36 | 3,958 |
| `RE-010-node115-signature-tracker-json/harness` | -@second | 271 | 13,619 | 52 | 5,499 |
| `RE-010-alt-action-deserializers/harness` | 4 | 301 | 44,391 | 53 | 3,676 |
| `RE-010-i3919-exchange-state-readers/harness` | 6@no-default,rmp,json,book,exchange,fam_a_decode/sizes,walk-lo,plain | 95 | 49,864 | 30 | 1,923 |
| `RE-002-node115-vendored-p16-json-readers` | -@second | 92 | 5,281 | 43 | 3,276 |
| `RE-010-alt-action-serializers/harness` | 3 | 293 | 6,142 | 2 | 128 |
| `RE-010-alt-action-serializers/harness` | 6 | 349 | 6,368 | 3 | 56 |
| `RE-010-alt-action-deserializers/harness` | 5 | 318 | 44,620 | 15 | 313 |
| `RE-001-node115-foundation-p07-seqmap-rmp-readers/harness` | -@value-drops | 241 | 52,898 | 10 | 774 |
| `RE-002-node115-alloc-p03-unit-splits` | 2 | 213 | 6,088 | 10 | 314 |

A range that several harnesses give is counted once, for the first. [summary.json](summary.json) has the bytes per owner.

**Placed cells are not a link of our objects.** A jump-table cell is `function + case offset - table`. The case offsets
are compiled. The function address is that of its registered window, and the table address is read from the `lea` of
the node function. The 157,116 bytes of jump tables therefore show equal case offsets, cell count and cell order, not
equal placement. The registry counts them as raw-equal, like the switch tables already on main
(owner decision of 2026-12-17 in #3929). `source_kind` names the placement, and `records.tsv` keeps the case offsets.

An earlier draft of this packet held 12,300 exception tables (561,684 B).
[elf-layout-data w1](../RE-002-i11364-elf-layout-data-w1-lsda/README.md) registered all but 128 of them first, so the
draft was dropped and only ranges that no other shard covers are taken here.

Harnesses are added in waves with `register.py --add`; `--all` takes the results of every harness again.

## Method

[harnesses.tsv](harnesses.tsv) lists existing harness crates of this repository. No `Cargo.lock` has a `registry+` entry.
Its last column is the build: `UNITS[@FEATURE,...]`, where `-` keeps the units of the profile and `no-default` turns the default
features off; `PACKAGE=N` sets the units of one package. These are builds that the packet of the harness names, or its documented features at other unit counts.
[rebuild.py](rebuild.py) builds each one twice, each time with a new empty `CARGO_HOME` and target directory, and requires
the same object digests ([builds.tsv](builds.tsv)). All builds go through the link `/tmp/node115-elf-data-core`, because
cargo hashes the checkout path into crate names and rustc orders codegen units by name.

[match.py](match.py) binds a compiled function to a registered window by its code only: same extent, equal bytes outside
relocation fields (at least eight), only relaxations that the psABI allows, and every direct call or jump field
(`E8`/`E9`) of the node reaching an FDE start, the PLT or the function itself. Its data is compared afterwards:

- **exception table**: at the address in the node's FDE. Tables with a type entry that names a symbol are left out.
- **jump tables**: a complete input section whose cells are all `R_X86_64_PC32` against the function. It can hold
  several tables; each starts where the function takes its address.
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
- Data of first-party storage functions is left to the packets of that component.

## Reproduce

```sh
p=research/work-items/RE-003-node115-elf-data-core-dec24-w1
python3 -B $p/verify.py --self-test            # no compiler needed
python3 -B $p/verify.py --self-test --rebuild  # builds every harness twice
python3 -m unittest tests.test_elf_data_core_dec24_w1_115 -v
```

[offline.log](offline.log) has the output of `rebuild.py` for every harness (two clean builds each), and then of
`verify.py --self-test --built`, which compares every record with those build results without compiling again.
For 15 harnesses the matching was repeated later on the kept objects of those two equal builds (`rebuild.py --match`).

An earlier version of this packet said that the two builds of `RE-001-node115-state-json-readers/harness` differ. That was
wrong. The two builds ran in different target directories, and jemalloc's C objects name the directory in
`.debug_line_str`, whose strings the assembler orders by content. All Rust objects and all other sections are equal. The
object digests now cover every section except `.debug_*` and its relocations.

The same version recorded the case offsets of 25 sections with several jump tables relative to the section start. Each
cell is relative to its own table. The registered bytes were right; the records now list every table with its start,
and `verify.py` compares the starts with the `lea` targets of the node function.
