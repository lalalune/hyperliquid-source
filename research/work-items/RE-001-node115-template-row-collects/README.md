# Collects over template rows, address rows and vote rows (0x3dc4670, 0x3d5e3f0, 0x3dcee80, 0x3d3a930)

- Component: foundation, dependency `rust-alloc` (issue #11390).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** Four complete functions of the standard library equal the bodies that rustc 1.95.0 emits for `collect` calls of the harness crates: equal length, no
difference outside relocation fields, equal unwind programs and exception tables.

| Function | Bytes | Raw equal | Relocation fields | What it is | Direct callers in the node |
| --- | --- | --- | --- | --- | --- |
| 0x3dc4670 | 761 | 714 | 12 | `Vec::from_iter` over checked rows, 48-byte results | 0x3d5c460, `try_process` |
| 0x3d5e3f0 | 336 | 300 | 9 | in-place `from_iter`, 0x98-byte rows in and out, checked | 0x3d5bfe0, `try_process` |
| 0x3dcee80 | 575 | 524 | 13 | `Vec::from_iter` over a consumed `BTreeMap`, 56-byte rows | 0x3bf12b0 and 0x3bf1740, exchange |
| 0x3d3a930 | 720 | 693 | 7 | `IntoIter::try_fold` of an in-place collect, 0xa0-byte rows in, 0x60-byte rows out | 0x3d5e200 |

`raw equal` counts equal bytes without masking. Relocation bytes are four per field.

## What the bodies show

- 0x3dc4670 stops at the first error (the error enum of the two `try_process` callers has 418 variants) and otherwise fills a vector of two strings per row.
- 0x3d5e3f0 reuses the buffer of the consumed vector. On an unwind it drops the finished 0x98-byte rows, then the rows that were not read.
- 0x3dcee80 reads a 20-byte key and a 32-byte value from each tree entry. The value starts with another tree. The callers work on a map from an address to a tree of
  addresses and a number.
- 0x3d3a930 copies bytes 0 to 0x3f and 0x80 to 0x9f of each row. It releases two sets in between: at +0x40 a set with 32-byte entries, at +0x60 one with 20-byte entries.
  Each set is a plain vector or a tree, told apart by the vector's capacity niche.

## Operands

Every relocation field was followed into the node. [records.json](records.json) holds the address of each field and the basis for it. The basis differs:

| Node address | Role | Basis |
| --- | --- | --- |
| 0x43bd910, 0x141e264, 0x1680cab | vector growth, allocation error, panic in cleanup | equal bodies in the harness build |
| 0x3d83990, 0x3d858d0 | drops of a string pair and of the partly built vector | equal bodies |
| 0x3d573d0, 0x3d5a4c0, 0x3d579f0 | drops of the in-place buffer, of a template row, of the row iterator | equal bodies |
| 0x3d540e0 | drop of the set with 20-byte entries | equal body |
| 0x3911120, 0x39094e0, 0x3904f30 | `BTreeMap` `IntoIter::dying_next` for 32-, 20- and 20-byte keys | place, and the registered rows name them `dying_next`; our bodies have 942, 922 and 958 bytes, each node body 938 |
| 0x393c300 | drop of the outer tree iterator | equal length, 19 bytes in another instruction order |
| 0x3d82ab0 | drop of the partly built 56-byte rows | place and row layout; our body has 979 bytes, the node's 352 |
| 0x37c16f0 | next checked row of 0x3dc4670 | **by place only**; our body has 1,448 bytes, the node's 497 |
| 0x3d3ac00 | `try_fold` of 0x3d5e3f0 | **by place only**; our body has 1,183 bytes, the node's 499 |
| 0x6355830, 0x635de30, 0x63f0a50 | `malloc`, `sdallocx`, `_Unwind_Resume` | registered jemalloc functions, PLT entry |

## Limits

- Types and names of the harness are stand-ins. The comparison fixes sizes, offsets and drop behaviour. It does not show the program's type names, and nothing here
  claims an owner for the calls: a library generic that names no type of the program in its body stays with the library.
- Error payloads that these bodies do not touch are not established.
- 0x3d3a930 depends on how rustc divides the crate: of the counts 2 to 8, 10, 12 and 16 only 3 codegen units give this body. At the others the
  two set releases stay calls or the function is inlined. The extra functions in [votes/src/lib.rs](votes/src/lib.rs) are there for that division.
- 0x3dcee80 also depends on it. It needs the unrelated function `inner_rows` in [address/src/lib.rs](address/src/lib.rs): without it the same `from_iter` has 675 bytes
  instead of 575. It matches at 16 and at 8 codegen units, not at 4 (582 bytes). `inner_rows` is a build device and no claim about the node.

## Reproduce

From the repository root with rustc 1.95.0 and its Linux x86-64 target:

```sh
python3 -B research/work-items/RE-001-node115-template-row-collects/verify.py --rebuild --controls
python3 -B tools/run_tests.py --only tests/test_template_row_collects_115.py
```

`harness/` holds the template collects (one feature per build), `address/` the address rows, `votes/` the vote rows. `verify.py` is the engine of
[RE-001-node115-vote-map-from-unique](../RE-001-node115-vote-map-from-unique/README.md) with one addition: a build marked `"mangling": "legacy"` leaves out the
`-Csymbol-mangling-version=v0` flag. Without options it replays the stored bodies, which keep the compiler's empty fields. [offline.log](offline.log) is the output of
the first command.
