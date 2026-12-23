# RE-009: caller- and data-backed function inventory of storage in node #115

- Component: `storage` (issue #3910). The identity gate stays false.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
  addresses. The binary is read as data and never run.
- Question: which functions make up storage, so that `total_function_windows` is a count from rules
  and not a guess?
- Claim status: the set is an observation under the rules below. It is a **lower bound** (see Limits).

## Rules

The rules and scripts are those of
[RE-011 evm-rpc function inventory](../RE-011-i3922-evm-rpc-function-inventory/README.md) (which takes
them from [RE-012 node-runtime](../RE-012-node115-node-runtime-function-inventory/README.md)), with
`ME = storage`. Functions are the complete `.text` FDEs decoded by
[RE-001 function owners](../RE-001-node115-function-owners/README.md). A caller is a direct call, a
RIP-relative address reference, or a function that references a `.data.rel.ro` vtable holding it.
Only two settings differ from evm-rpc:

- `LOWER` (the upward Location rule) is `foundation`, `serialization` and `constants`: the `base`,
  `bincode_fork` and `global_constants` crates, which `db` may use and which cannot use `db`. No row
  needed the upward rule, or any B rule: every function that holds a `db/src` Location is already a
  registered storage window.
- [typed-callees.tsv](typed-callees.tsv) lists one row and [closure-bodies.tsv](closure-bodies.tsv) none.
  `verify.py` skips the closure controls when that list is empty, and its seed control drops the counted
  caller of a private-callee row (storage has no B row to drop).

## Result ([summary.json](summary.json), [offline.log](offline.log))

| Set | Functions | Bytes | Compared |
| --- | ---: | ---: | ---: |
| A registered (storage, no dependency tag) | 126 | 95,495 | 126 (41 raw-equal) |
| C private callee | 3 | 5,162 | 0 |
| C typed callee | 1 | 231 | 0 |
| **Counted** | **130** | **100,888** | **126** |
| library, only storage callers (rocksdb crate) | 3 | 4,501 | not counted |

`total_function_windows` for storage is 130. 126 are compared (95,495 B): 41 raw-equal and 85 equal
outside relocation fields. Not compared: the three C private callees 0x57c49f0 (1,840 B), 0x57c5120
(1,967 B) and 0x5828a30 (1,355 B), whose only caller is the archive forwarder 0x5b57860, and the
typed callee 0x1696780 (231 B, `drop_in_place<ArcInner<OwnedDbDir>>`: only caller the
`OwnedDbDir::new` landing pad 0x16961b0, calls the foundation window 0x1570bf0).

## Cross-check ([checks.py](checks.py))

Against the owner-checked [storage inventory](../RE-009-i3910-storage-inventory-owners/README.md): all 27
`proved` rows and 99 of its 112 `lead` rows are A rows here, and 2 `lead` rows are C rows. No A window
has an owners-table `proved` owner other than storage. 11 `lead` rows (9,634 B) are **not counted**,
because no rule here admits them: 0x1505de0, 0x22b6070, 0x22b6220, 0x231bc30, 0x231e880, 0x231eb90,
0x231ef30, 0x2698000, 0x2b3ddb0, 0x38c3240 and 0x41d5d90. They carry no `db/src` Location, and they have
no callers or have callers outside the counted set. For example, 0x2698000 (the block range scan) has
one decoded caller, the vendored tokio blocking-task poll 0x2b230d0, which nothing calls directly.

## Limits

- Observation: the count includes only functions that rules A to C reach. Generic storage code
  instantiated and called from other components, task bodies reached through tokio vtables, and the 11
  rows above are outside it. The true storage total is at least 130 and probably about 141.
- Inference: the 3 library rows are rocksdb crate instances that only storage calls. They stay dependency
  code and are not counted, as in RE-011.
- Unknown: functions inlined entirely into callers of other components leave no FDE and cannot be counted.

## Reproduce

```sh
P=research/work-items/RE-009-i3910-storage-function-inventory
(cd "$P" && python3 -B inventory.py && python3 -B verify.py && python3 -B checks.py)
python3 tools/run_tests.py --only tests/test_storage_function_inventory_3910_115.py
```
