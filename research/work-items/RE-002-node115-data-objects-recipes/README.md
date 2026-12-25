# RE-002 · Which open data objects of node #115 does a harness give when it is built by its own packet's recipe?

- Component ID: whole ELF, data sections. Issue #11363 (part of #3929).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses. The node was
  only read, never run.
- Source commit: harnesses, code windows and data windows as on `main` at `f1acf3a3ce`.
- Claim status: observation (equal bytes at the node's own addresses). Owners are an inference from the reading function.
- Scope: `.rodata`, `.data.rel.ro`, `.data`. No unwind section, no `.got`, no `.rela.dyn`. No gate is requested.

## Result

[RE-002-node115-data-objects-rerun](../RE-002-node115-data-objects-rerun/README.md) built harnesses with their default settings.
None of the 131 functions whose jump tables are registered here is paired by those builds. Many packets match such functions only with
chosen features, codegen units, compiler flags or a patched source. This packet runs those recipes unchanged
([recipes.tsv](recipes.tsv)) and compares the results with the rules of the earlier packet.

It registers **1,079 objects, 92,251 bytes**, all raw-equal, with 465 checked pointer slots.

| Bytes in a registered data window | Before | Now | Of |
| --- | ---: | ---: | ---: |
| `.rodata`, `.data.rel.ro` and `.data` | 8,113,679 | 8,205,930 | 8,822,864 |
| of these, jump tables | 4,186,876 | 4,258,812 | 4,420,868 |

| Section, kind | Objects | Bytes |
| --- | ---: | ---: |
| `.rodata` jump table | 131 | 71,936 |
| `.rodata` text, referenced | 598 | 8,647 |
| `.data.rel.ro` Rust vtable | 74 | 3,928 |
| `.rodata` text, length from a slice | 116 | 3,874 |
| `.data.rel.ro` string slices | 72 | 2,480 |
| `.rodata` constant loaded by code | 84 | 1,330 |
| `.data.rel.ro` string pointer table | 1 | 32 |
| `.rodata` zero bytes, referenced | 3 | 24 |

| Owner tag | Objects | Bytes |
| --- | ---: | ---: |
| none (first party) | 787 | 65,149 |
| vendored-crates | 225 | 23,575 |
| rust-core, rust-alloc, rust-std | 43 | 2,989 |
| native-libraries | 24 | 538 |

The ten builds that give the most:

| Build | Objects | Bytes |
| --- | ---: | ---: |
| `config-median-user-state-readers.first-state12` | 82 | 12,008 |
| `risk-oracle-dispatch.risk.a` | 28 | 8,028 |
| `exchange-map-readers-first` | 251 | 7,365 |
| `serialization-template-role` | 3 | 5,832 |
| `config-median-user-state-readers.first-file` | 81 | 5,704 |
| `exchange-misc-readers` | 60 | 5,486 |
| `main-hip3-twins-16` | 61 | 5,407 |
| `ip-overrides-reader-p02` | 8 | 3,830 |
| `staking-link-tuple-p02` | 29 | 3,584 |
| `action-drop-units.v-oracle` | 8 | 3,520 |

[results.json](results.json) lists all 74 builds: 68 object directories made by recipes and 6 further harnesses with
default settings. 21 of them add nothing that another build or window did not already give.

## Evidence

- [records.json](records.json): one record per object. Address, size, section, kind, compiled section name, build, offset and
  digest in `data.bin`, `R_X86_64_RELATIVE` slots with addends, and one reference that leads to it.
- [data.bin](data.bin): the compiled bytes of the objects, one after the other.

The five rules are those of the [earlier packet](../RE-002-node115-data-objects-rerun/README.md#evidence), and
[register.py](register.py) runs its code:

1. A compiled function equals a node function outside relocation fields. Its relocation names the compiled object, and the
   node's own operand or pointer slot gives the address. Nothing is searched by content.
2. The compiled bytes equal the node's bytes.
3. The pointer slots are exactly the node's RELATIVE slots of that range, and they lead to objects that are equal too.
4. A registered code window reads the object (962 objects), or a pointer slot of a kept or registered object names it (117).
5. No other registered window holds any byte of it.

Left out: 28,583 equal ranges that touch a registered window, 112 that hold only pointer slots, 66 that no registered code
reaches, 0 inside a larger object.

**Jump tables (131 objects, 71,936 bytes, 17,984 cells).** The case offsets are compiled. The cells are *placed* at the #115 function
and table addresses, the method accepted in #3929. This shows equal offsets, count and order, not equal placement.

**Pointer slots** compare as zero with zero. Their addends are the node's own `.rela.dyn` values and are no evidence for `.rela.dyn`.

## Reproduce

```sh
p=research/work-items/RE-002-node115-data-objects-recipes
(cd $p && sha256sum -c MANIFEST.sha256)
python3 $p/verify.py                                   # seconds, no build
python3 -m unittest tests.test_node115_data_objects_recipes
# the comparison itself; offline, about 2 hours on 4 cores
python3 research/work-items/RE-002-node115-data-objects/scan.py
python3 $p/recipes.py                                  # writes work/dobj/captures
grep ^cargo $p/builds.txt > work/plain.txt && python3 research/work-items/RE-002-node115-data-objects-rerun/rerun.py work/plain.txt
python3 $p/register.py --shards
```

[verify.py](verify.py) does not use the builds. It checks bytes, slots, addends and the recorded reference of each object against the
node, and that every jump-table cell leads to an instruction boundary of the function that reads the table. It then confirms that 7
changed inputs are refused (byte, address, size, addend, missing slot, reference, section). Output: [offline.log](offline.log).

rustc 1.95.0 (59807616e), GCC 13.3.0 and clang 18.1.3 for C code of the harnesses, Python 3.12, Capstone. Cargo ran with
`CARGO_NET_OFFLINE=true`; nothing was fetched.

## Limits

- The recipes choose features, unit counts and flags that make a function match. They are build devices and say nothing about the
  original build. Equal data does not prove a type name either.
- The builds ran once each on 2026-12-25; they were not repeated to compare digests.
- A small compiled function can stand for several node functions. Each is compared with its own data.
- Section order, final placement and string merging of the original link are not shown.
- Not built, because the local cache lacks a crate at the locked version: `RE-010-node115-locus-msgpack-readers`,
  `RE-010-node115-exchange-readers` and `RE-008-node115-cstaking-map-readers` (libc 0.2.192), `RE-009-i3910-account-visitor`
  (base64 0.20.0), `RE-002-node115-alloy-chains-named` (alloy-chains) and both harnesses of `RE-001-node115-unit-sweep`
  (hyper, axum-extra). The lock file of `RE-010-i3912-direct-action-decoders` is out of date, so it was left out too.
- Three functions of `RE-008-alt-state-type-decoders` (0x19d31c0, 0x30bcb40, 0x497abe0; 18 jump tables) differ in length from their
  compiled counterpart, so no build pairs them.
- 616,934 bytes of the three sections are in no data window. The largest groups are text (193,664), jump tables (162,056), panic
  locations (55,704) and Rust vtables (52,608).

Next question: which harness gives the functions behind the remaining jump tables an equal length?
