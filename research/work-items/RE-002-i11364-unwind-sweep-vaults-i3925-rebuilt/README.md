# RE-002 11364, 3925: unwind records and data of rebuilt vaults functions

Linux x86-64 node 115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses. MIT. Static analysis only: the
node binary is read as data, and no rebuilt program is linked or run. rustc 1.95.0 (59807616e 2026-04-14).

Many vaults functions already have an equal rebuilt body, but no packet had compared their unwind record or registered
the constants, strings and tables that they use. This packet rebuilds 18 existing harnesses and compares both.

## Result

- **12 unwind records are equal** (range, CFA program, CIE, personality, LSDA; [results.tsv](results.tsv)): `0x1ec1710`,
  `0x1f368f0`, `0x28b9990`, `0x366a620`, `0x366aca0`, `0x366b0d0`, `0x44a7170`, `0x44a97b0`, `0x44ad9e0`, `0x44af2f0`,
  `0x4d7f660`, `0x5b064c0`. Eleven had no verdict. `0x366aca0` had `padding` from another build; in the build of the
  `create-row` case it is equal.
- **65 data objects are equal, 3,331 bytes** ([records.json](records.json), [objects.bin](objects.bin)): 57 in `.rodata`
  (constants, names, messages, two jump tables, the table of powers of ten) and 8 in `.data.rel.ro` (three descriptions
  of expected JSON structs, five `Debug` tables). They are registered in
  `research/data-windows/five-vaults-1225-data.json`.

An object counts only if a rebuilt function that equals the node function outside its relocation fields refers to it
at the same place, or if such an object points to it.

## What is taken from the node

- Pointer words are zero in the file, in the node as in the rebuilt object. The addends of the 8 `R_X86_64_RELATIVE`
  entries are read from the node's `.rela.dyn`. What they point to is compared only for constant data.
- The two jump tables (`0x5d0cb0`, `0x7bfdb0`, 14 entries each) hold distances from the table to labels of the
  function. The labels come from the rebuilt object, the two start addresses from the node.
- `components.json` lists the objects and their component. 62 are `vaults`: no other component has more code
  references to them. The table of powers of ten is mostly used by `assets`. The text `user_states` has users in five
  components (`l1-shared`), and the message of `Result::unwrap` is from the standard library (`foundation`).

## Builds

[cases.json](cases.json) names for each case the harness, its patches, edits and codegen units. They repeat the recipes of
the packets in the `owner` field. `packet.py` replaces the build script of `tikv-jemalloc-sys` by one without the C
library, since nothing is linked. All objects after ThinLTO are compared.

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-vaults-i3925-rebuilt
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
d=$(mktemp -d)
python3 -B $p/packet.py --build "$d"
python3 -B $p/packet.py --rebuilt "$d"
python3 -m unittest tests.test_unwind_sweep_vaults_i3925_rebuilt_115
```

[offline.log](offline.log) is the output of the two commands. That run also built three harnesses (`create-vault`,
`withdraw3`, `batch-3`) that are no longer in `cases.json`, because other packets registered their objects first. The
controls change one bit of every object, one addend of every relocation and one CFA byte of every unwind record; all 85
are rejected.

## Limits

Equal bytes do not prove that the node's source has the same types or names. No gate is changed.
