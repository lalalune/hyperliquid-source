# RE-001 3925: four data objects of the user-state readers

- Component `vaults` (issue 3925). Target: Linux x86-64 node 115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run. ELF virtual addresses.
- Result: four `.data.rel.ro` objects, 96 bytes, equal to compiled ones and registered as data windows in
  `research/data-windows/five-vaults-user-state-1225.json`. None had a window. No gate changes.

| Address | Bytes | Object | Read by |
| --- | ---: | --- | --- |
| `0x64200b8` | 16 | `&str` record of `struct UserState with 4 elements` | `0x1e8fbd0` |
| `0x6424d70` | 32 | vtable of a visitor without fields, method `0x292cd10` | `0x1e8fbd0` |
| `0x647b3a8` | 16 | `&str` record of `struct UserState with 4 elements` | `0x4010050` |
| `0x647fda0` | 32 | vtable of a visitor without fields, method `0x44dc950` | `0x4010050` |

The two readers are on the list of
[RE-001-node115-vaults-binary-inventory](../RE-001-node115-vaults-binary-inventory/README.md) as vaults functions. These
were the only `.data.rel.ro` objects without a window that the decided functions of that list name (audit of
2026-12-25 on c2457c6bf6; 202 of 206 were covered).

## Method

[rebuild.sh](rebuild.sh) compiles [probe.rs](probe.rs) and a small final crate with rustc 1.95.0, opt-level 3 and ThinLTO.
[data.py](data.py) compares:

- all 96 bytes without a mask. The pointer word of each object is zero in both files;
- the only dynamic relocation in each extent, `R_X86_64_RELATIVE` at offset 0 (record) or 24 (vtable). Its addend is taken
  from the node, not predicted;
- where the addend leads. For a record: the compiled text. For a vtable: a function of 25 bytes with the bytes of the
  compiled method outside the one field that names its text, and that field leads to the compiled text.

The controls flip each byte once and change a slot, a text, a method, a reader and the set; all are rejected
([offline.log](offline.log)).

The texts were written after reading the node. Equality confirms spelling, extent and layout, not the source names. The
trait of `probe.rs` stands for serde's `Expected`; the methods have windows of other packets and are not credited here.

## Reproduce

```sh
P=research/work-items/RE-001-i3925-vaults-user-state-data
(cd "$P" && shasum -a 256 -c MANIFEST.sha256)
bash $P/rebuild.sh "$(mktemp -d)"
python3 -B $P/data.py
python3 tools/run_tests.py --only tests/test_vaults_user_state_data_115.py
```
