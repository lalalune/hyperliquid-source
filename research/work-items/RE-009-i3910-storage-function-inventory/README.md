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
  caller of the private writer with the writer’s registration withheld.

## Results for #3910

[The current replay](recount.log) checks all registered Storage functions
against the decoded graph and [generated coverage](../../catalogue/byte-coverage.json).
[The earlier log](offline.log) retains the upstream 145-row run, including two normalized entries.

| Set | Functions | Bytes | Compared | Byte-equal after placement |
| --- | ---: | ---: | ---: | ---: |
| A registered first-party Storage | 130 | 111,507 | 130 | 130 |
| B and C | 0 | 0 | 0 | 0 |
| Library with only Storage callers | 1 | 1,625 | 1 | Excluded |
Every counted function has a matching full extent with zero masked bytes.
Some earlier registrations used observed operands, including the two
[checkpoint folds](../RE-009-i3910-checkpoint-placement/README.md) and
the [archive constructor](../RE-009-i3910-constructor-order/README.md).
This count measures placed bytes. It cannot establish independent prediction
of every relocation or identity of each callee.

The [archive writer at 0x5828a30](../RE-009-i3910-archive-private-placement/README.md)
has one caller, the forwarder at 0x5b57860. With the writer's registration
withheld, the original private-callee rule still selects its 1,355-byte
extent. Removing that caller or shifting the writer by four bytes must
fail. A separate control rejects a renamed registration. The registered
[owned directory release at 0x1696780](../RE-009-i3910-owned-placement/README.md)
still has a typed caller check through the foundation release at 0x1570bf0.

The [eight-byte tracker at 0x51eb190](../RE-009-i3910-entry8/README.md)
is called by the block writer at 0x5828b02. Both independent source
images reproduce 1,625 bytes with 41 fields. Following the ownership
decision in 9b47f3206e the live registration is rust-alloc. Its
Storage-specific closure stays in the comparison as supplemental evidence.
It adds zero bytes to A.

The [MessagePack adapters](../RE-009-i3910-db-markers/README.md) at
0x25eaba0, 0x3d525a0 and 0x57d0ec0 remain vendored dependencies.
The [IP formatter at 0x5a2ee00](../RE-009-i3910-ip-ownership/README.md)
belongs to consensus.

## Cross-check and limits

The [earlier owner audit](../RE-009-i3910-storage-inventory-owners/README.md)
has 27 proved rows and 112 leads. All 27 proved rows and 100 leads
are in A. The [cross-check](checks.py) finds four first-party functions
registered elsewhere and eight dependencies among the remaining 12 leads
(7,452 bytes). All have registrations. Another 15 (13,311 bytes) counted rows
lie outside the proved and lead sets. The owners table gives no A row
a proved alternative owner. Adding all 419,235 GOT edges changes zero rows.

The denominator is a lower bound under rules A through C. Inlining removes
independent boundaries. Shared helpers and typed wrappers can have callers
in other components. Native library behavior, persistent formats and
runtime-initialized data require separate checks.

## Reproduce

```sh
make catalogue
P=research/work-items/RE-009-i3910-storage-function-inventory
(cd "$P" && python3 -B inventory.py && python3 -B verify.py && python3 -B checks.py)
python3 tools/run_tests.py --only tests/test_storage_function_inventory_3910_115.py
```

2026-12-25: the inventory was generated again after 12 more functions moved to `foundation` and `abci`
(`RE-009-i3910-disputed-owners`). It counts 130 functions, 111,507 B, all raw-equal.
