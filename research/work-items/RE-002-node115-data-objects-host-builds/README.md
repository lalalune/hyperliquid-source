# RE-002 · Which open data objects of node #115 do committed harnesses give when they are built for the host, without `--target`?

- Component ID: whole ELF, data sections. Issue #11363 (part of #3929).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses. The node was
  only read, never run.
- Source commit: harnesses, code windows and data windows as on `main` at `27598f7c24`.
- Claim status: observation (equal bytes at the node's own addresses). Owners are an inference from the reading function.
- Scope: `.rodata`, `.data.rel.ro`, `.data`, and two functions that read such data. No unwind section, no `.got`, no `.rela.dyn`.
  No gate is requested.

## Result

The builds of the [crate-builds packet](../RE-002-node115-data-objects-crate-builds/README.md) used `cargo build --target`. That
option changes the crate ids, and with them the order and grouping of codegen units, so some functions that a packet matched no longer
matched. [host.sh](host.sh) builds a harness as its own packet does. 145 recipes were run ([recipes.tsv](recipes.tsv)).

It registers **505 objects, 28,287 bytes**, all raw-equal, with 317 checked pointer slots.

| Bytes in a registered data window | Before | Now | Of |
| --- | ---: | ---: | ---: |
| `.rodata`, `.data.rel.ro` and `.data` | 8,512,325 | 8,540,612 | 8,822,864 |
| of these, jump tables | 4,335,828 | 4,345,764 | 4,420,868 |

| Section, kind | Objects | Bytes |
| --- | ---: | ---: |
| `.rodata` jump table | 17 | 9,936 |
| `.rodata` text, referenced | 241 | 9,241 |
| `.data.rel.ro` Rust vtable | 78 | 3,296 |
| `.rodata` text, length from a slice | 44 | 2,332 |
| `.data.rel.ro` panic location | 68 | 1,632 |
| `.rodata` binary data, referenced | 14 | 776 |
| `.data.rel.ro` string slices | 31 | 656 |
| `.data.rel.ro` struct with pointers, type undecided | 1 | 208 |
| `.rodata` constant loaded by code | 6 | 106 |
| `.data.rel.ro` string pointer table | 3 | 96 |
| `.data` plain words, type undecided | 1 | 4 |
| `.data` bytes smaller than a word | 1 | 4 |

| Owner tag | Objects | Bytes |
| --- | ---: | ---: |
| vendored-crates | 236 | 16,322 |
| none (first party) | 259 | 11,763 |
| rust-alloc | 4 | 124 |
| rust-core | 6 | 78 |

The builds that give the most:

| Build | Objects | Bytes |
| --- | ---: | ---: |
| `evm-identity-batch-4` | 21 | 5,544 |
| `clearinghouse-reader-main.RE-007-node115-clearinghouse-reader_main_release_deps` | 39 | 4,630 |
| `config-median-user-state-readers-r.first-state16` | 1 | 2,572 |
| `clearinghouse-reader-third` | 18 | 2,269 |
| `i3912-outcome-json-visit.o_reference` | 33 | 1,140 |
| `i3917-bridge-arbitrum-contract-registry-control` | 16 | 960 |
| `i3915-vtable` | 33 | 922 |
| `alloy-evm-tx-env` | 18 | 837 |
| `i3922-evm-rpc-parse-errors` | 17 | 755 |
| `ledger-delta-json.o_objects` | 48 | 633 |
| `chain-awsname-decoders` | 1 | 632 |
| `i3929-elf-http-errors` | 15 | 575 |

[results.json](results.json) lists all 209 object directories. 147 of them add nothing.

Two functions get a code window that is equal outside its relocation fields. Both read jump tables that could not be registered before:

| Function | Bytes | Raw equal | Relocation fields | Harness | Before |
| --- | ---: | ---: | ---: | --- | --- |
| `0x30bcb40` rmp-serde `any_inner` of the perp UserState visitor | 9,834 | 9,342 | 128 | `RE-002-node115-config-median-user-state-readers`, state program, 16 units | window with another length (10,281) |
| `0x2f970d0` `visit_seq` of ExchangeMisc over a byte sequence | 2,427 | 2,289 | 39 | `RE-009-node115-owned-tree-map-readers`, rmp | no window |

## Evidence

- [records.json](records.json): one record per object. Address, size, section, kind, compiled section name, build, offset and
  digest in `data.bin`, `R_X86_64_RELATIVE` slots with addends, and one reference that leads to it.
- [data.bin](data.bin): the compiled bytes of the objects, one after the other.
- [functions.json](functions.json), [functions.bin](functions.bin): the two functions as compiled, with every relocation field, its
  target in the node and the state of that target ([functions.py](functions.py)).

The five rules are those of the [rerun packet](../RE-002-node115-data-objects-rerun/README.md#evidence), and
[register.py](register.py) runs its code. One path is new: [relative.py](relative.py) follows the 32-bit cells of a relative string
table to its texts, and each text must be equal at the address that the node's cell gives. Every registered object is also reached by
an operand (435 objects) or a pointer slot (70 objects). For 12 of the latter (287 bytes) the slot lies in an equal object that
a registered code window reaches but that holds only pointer slots and is not registered itself.

Left out: 44,489 equal ranges that touch a registered window, 149 that hold only pointer slots, 736 that no registered code
reaches, 741 whose pointer slots differ, 0 inside a larger object.

**Jump tables (17 objects, 9,936 bytes, 2,484 cells).** The case offsets are compiled. The cells are *placed* at the #115 function
and table addresses, the method accepted in #3929. This shows equal offsets, count and order, not equal placement.

**Pointer slots** compare as zero with zero. Their addends are the node's own `.rela.dyn` values and are no evidence for `.rela.dyn`.

**Panic locations.** The directory in front of a file name is given to the compiler, taken from the node's own strings.

**Callees of the two functions.** Equal bytes outside the relocation fields do not cover the operands. In 0x30bcb40, 105 of 128 fields
lead to equal data or an equal body, 18 to a callee whose compiled body differs and 5 to an import. In 0x2f970d0 it is 32, 2 and 5 of 39.

## Reproduce

```sh
p=research/work-items/RE-002-node115-data-objects-host-builds
(cd $p && sha256sum -c MANIFEST.sha256)
python3 $p/verify.py                                   # seconds, no build
python3 -m unittest tests.test_node115_data_objects_host_builds
# the comparison itself, offline; first scan.py and cargo_home.py as in the README of the crate-builds packet
python3 $p/run.py                                      # writes work/dobj/captures
python3 $p/register.py --shards
```

[verify.py](verify.py) does not use the builds. It checks bytes, slots, addends and the recorded reference of each object against the
node, and that every jump-table cell leads to an instruction boundary of the function that reads the table. It confirms that 7 changed
inputs are refused, and compares the two functions with `tools/byte_progress.py`. Output: [offline.log](offline.log).

rustc 1.95.0 (59807616e), GCC 13.3.0, Python 3.12, Capstone. Cargo ran with `CARGO_NET_OFFLINE=true`; nothing was fetched.

## Limits

- The recipes choose features, unit counts and flags that make a function match. They say nothing about the original build, and equal
  data does not prove a type name.
- Some first-party harnesses hold texts that their packets read from the node earlier. For these, equal bytes confirm the
  transcription and the reference, not an independent source.
- Each recipe was built once. Section order, final placement and string merging of the original link are not shown.
- 24 more recipes gave no objects to compare. In five packets the lock file no longer fits the manifest, so `--locked` refuses:
  `RE-009-node115-archive-index`, `RE-009-node115-loaded-evm-tables`, `RE-012-node115-tcp-reports`, `RE-012-i3911-b-forward` and
  `RE-010-node115-dex-disable-precedence`. Four need a crate that was not in the private cargo home: lz4-sys 1.9.4,
  zstd-sys 2.0.13+zstd.1.5.6, openssl-probe 0.1.5 and ed25519-consensus. The others need arguments or input files, or delete their
  objects.
- Equal but not registered, because the data comparator counts only bytes outside pointer slots: 149 objects of pointer slots only
  (string and function pointer tables).
- Relative string tables (`switch.table.*.rel`) are not registered. Each cell is the distance to a text, so all bytes would have to be
  taken from the node.
- 282,252 bytes of the three sections are in no data window. 6,236 of them are alignment zeros. The rest by cause:

| Cause | Objects | Bytes | Largest kinds |
| --- | ---: | ---: | --- |
| the window exists, no build here gives an equal function | 4,183 | 133,241 | jump table 45,032, text, referenced 32,089, Rust vtable 13,272 |
| the reading function has no code window | 1,907 | 75,677 | jump table 30,072, text, referenced 13,305, function pointer table 8,232 |
| function equal, but the object differs (for example a panic location with another line) | 681 | 17,560 | panic location 4,728, text, length from a slice 4,710, text, referenced 2,517 |
| function equal, but a slot leads to a function that differs (other type instance) | 324 | 17,240 | Rust vtable 10,600, tokio task table 6,640 |
| pointer table: holds only pointer slots, or a slot leads to a function that differs | 211 | 12,832 | function pointer table 6,704, string pointer table 5,904, struct with pointers, type undecided 224 |
| no function refers to it | 191 | 12,636 | binary data, not referenced 11,352, binary data behind text 875, text, not referenced 409 |
| relative string table: every byte depends on placement | 62 | 3,856 | relative string table 3,856 |
| the window exists, its harness needs a crate that is on no machine | 101 | 2,974 | text, length from a slice 1,762, text, referenced 1,042, Rust vtable 128 |

Next question: which component packets can give the functions without a code window that read the remaining tables?
