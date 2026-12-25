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
| A registered (storage, no dependency tag) | 145 | 115,773 | 145 (143 raw-equal) |
| C private callee | 0 | 0 | 0 |
| C typed callee | 0 | 0 | 0 |
| **Counted** | **145** | **115,773** | **145** |
| library, only storage callers (rocksdb crate) | 1 | 1,625 | not counted |

`total_function_windows` for storage is 145 and all 145 are compared: 143 raw-equal and 2 equal only outside
relocation fields, 0x2ddea30 (153 B) and 0x5828a30 (1,355 B).

Refresh 2026-12-25 on main 0b5f178f3a: `research/progress.json` still said 135 while the registry already held more
storage windows than that. The four C rows of the last count (0x1696780, 0x57c49f0, 0x57c5120, 0x5828a30) are registered
and compared now, so they are A rows. Twelve functions join A: 0x15024a0, 0x15028f0, 0x1505a50, 0x1535fd0, 0x22b6070,
0x22b6220, 0x2698000 and 0x41d5d90 (`node115-storage-3910-dec24-*`), and the copies 0x277fc00, 0x2ddea30, 0x2ee7a10 and
0x3d8fc80. Two left it because the registry gives them to another owner: 0x3d48680 (121 B) and 0x5a2ee00 (61 B). Raw-equal rises from 41
to 143 because later packets placed the relocation fields. With no C row left, `verify.py` tests its C controls on an A
row that satisfies the C rule (no Location, only counted callers).

Refresh 2026-12-24: the first count (130) was made before
[RE-009-i3910-table-entry-count](../RE-009-i3910-table-entry-count/README.md) registered five
`BTreeMap::Entry::or_insert_with` instances whose inlined closure is storage code (0x3704210, 0x3704880,
0x3704e80, 0x51eb7f0, 0x51ebd90, 7,577 B). They are now A rows. Two of them were library rows before;
the third library row, 0x51eb190 (1,625 B, the same function for an eight-byte suffix, caller 0x5828a30),
is not registered and stays a library row, so it is not counted.

## Cross-check ([checks.py](checks.py))

Against the owner-checked [storage inventory](../RE-009-i3910-storage-inventory-owners/README.md): all 27 `proved` rows and 103 of its
112 `lead` rows are A rows here. 15 A rows (13,311 B) are outside its proved and lead sets. No A window has an owners-table `proved`
owner other than storage. The 9 other `lead` rows (6,474 B) are **not counted**: 0x231bc30, 0x231e880, 0x231eb90, 0x231ef30 and
0x2b3ddb0 are registered under storage with a dependency tag, 0x1505de0 is registered as foundation, 0x38c3240 and 0x3d48680 as evm, and
0x5a2ee00 as consensus. All nine are registered.

GOT-edge control (checks.py): the caller graph above has no edge for a call through a `.got` slot. Adding all 419,235 such edges and
rerunning the rules changes no row.

## Limits

- Observation: the count includes only functions that rules A to C reach. Generic storage code
  instantiated and called from other components, task bodies reached through tokio vtables, and the 9
  rows above are outside it. The true storage total is at least 145.
- Inference: the library row is a rocksdb crate instance that only storage calls. It stays dependency
  code and is not counted, as in RE-011.
- Unknown: functions inlined entirely into callers of other components leave no FDE and cannot be counted.

## Reproduce

```sh
P=research/work-items/RE-009-i3910-storage-function-inventory
(cd "$P" && python3 -B inventory.py && python3 -B verify.py && python3 -B checks.py)
python3 tools/run_tests.py --only tests/test_storage_function_inventory_3910_115.py
```
