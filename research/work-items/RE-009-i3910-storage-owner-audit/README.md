# RE-009 node 115: owners of the windows credited to storage (issue 3910)

- Component: `storage` (scope `db/*` in `research/components.json`).
- Target: `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed.
- Claim: 48 of the 147 first-party windows registered as `storage` (27,158 B) are owned by another
  component. Their `component` field and, where it named storage or db, their label were corrected.
  No window was added, removed or re-matched, and no gate changes.

## Result

| Registered as storage | Functions | Bytes | Rule |
| --- | ---: | ---: | --- |
| `foundation` | 11 | 4,073 | `base-segment` |
| `foundation` | 3 | 555 | `base-type` |
| `node-runtime` | 6 | 686 | `reviewed-move` |
| `abci` | 3 | 7,473 | `abci-hash` |
| `evm` | 2 | 1,022 | `location` |
| `evm` | 23 | 13,349 | `wire-type` |
| `storage`, confirmed | 15 | 16,648 | `location` |
| no rule applies, left as registered | 84 | 29,083 | `none` |

The same rules were run over the 93 uncompared functions (73,224 B) that address proximity had
allocated to storage. Only 4 (12,842 B) are proven `db` code: `0x25d3f20`, `0x4468e30`, `0x59ffa30`
and `0x57c6530`. 18 (16,532 B) are proven to belong elsewhere: 16 `foundation`, 1 `abci`
(`0x38c40f0`), 1 `assets` (`0x5a00b00`). 71 (43,850 B) stay undecided. `audit.tsv` has one row each.

## Observations

- `.text` from `0x14c2a40` to `0x15ed290` holds 83 functions that cite first-party panic Locations.
  Every one of those Locations is in `base/src`. `audit.py` fails if another crate appears there.
- Functions in that range are called by functions that cite only `base/src`: `0x1500d20` (is_file) by
  `0x1546000` (`base/src/daily_liner.rs`), `0x15020f0` by `0x14c3b30` (`base/src/liner.rs`),
  `0x1502da0` by `0x1534810` (`base/src/production.rs`).
- Each `Exchange::abci_hash` copy has one reference, a call from a `run_maybe_blocking` body
  (`base/src/u.rs`) that is in turn called from a function citing `l1/src/abci/abci_hash.rs`.
- 23 windows are field identifier visitors (`visit_bytes`, `visit_str`) of the `alt_evm_decode` wire types
  `TxLegacyWire`, `TxEip2930Wire`, `TxEip1559Wire`, `TxEip4844Wire`, `TxEip7702Wire`, `BlockBodyWire`,
  `TransactionSignedWire` and `ReceiptWire`. Every reference to each comes from a registered `evm` window whose label is the
  MessagePack `Deserialize` visitor of the same type. Masked twins are checked equal to their source first.
- `0x38c2580` cites `l1/src/evm/hash.rs` and `0x3915d30` cites `l1/src/evm/evm_db.rs`. Neither cites `db`.

## Inferences

- `db` uses `base`, and Cargo forbids cycles, so `base` code cannot name `db` items. A function that
  `base` calls directly is therefore not `db` code.
- A function between two `base` functions, in a run without any other first-party crate, was emitted from
  the `base` crate. This relies on rustc writing each crate into its own objects. It is weaker than a
  direct `base` caller; `basis` in `audit.tsv` says which of the two applies (`segment only`).
- Six functions outside the segment equal a function inside it apart from rel32 and rip-relative fields, so
  they are taken to be further copies of `base` code. `0x57d19b0` and `0x5616b50` reference the same
  addresses as `0x1500a40` and `0x15a0290`. `0x57c41a0` and `0x1500470` use their own jump tables and
  string tables, whose first entries both read `NodeMetadata`. `0x422f740`, `0x1740910` and `0x4773fc0`
  share the string at `0x44e417` with `0x15058c0`. For `0x422f740` the callees were compared too: they are
  its own copies of the io::Error drop, the MessagePack error drop and `format_err`.

- Update 2026-12-22: 13d4fcee0a (foundation-lead, agreed with node-runtime-lead) moved the `node_artifacts`
  windows to `node-runtime` by type-name loads and call edges, recorded in
  `RE-001-node115-foundation-node-artifacts-owner/moved.tsv`. Six registered rows here (`0x1500470`, `0x1500a40`,
  `0x15a0290` by segment, `0x5616b50`, `0x57c41a0`, `0x57d19b0` by base copy; 686 B) and six allocated rows
  (`0x14ff880`..`0x15001f0`, 1,952 B) are on that list. `audit.py` now takes the reviewed move first (rule `reviewed-move`): the base-segment and base-copy
  rules locate the crate that emitted generic code, while the move packet names the type the code serves. With it
  the registry disagrees with no row; before it, `--check` reported 11 disagreements and failed.

## Limits

- A function that cites only `base/src` outside the segment is not decided, because `base` code is
  inlined into every crate above it. `0x1696b10` is such a case and stays `storage`.
- The 107 undecided windows include generic code over `db` types and functions without any Location. The
  checkpoint hash elements and the snapshot drops are among them. Their
  present owner is neither confirmed nor refuted here.
- `wire-type` reads the type from the registered labels of the window and of its callers. Those labels come
  from compiled matches of the decoders ([RE-011-alt-evm-decoders](../RE-011-alt-evm-decoders/README.md)); the
  rule does not reread the type from the bytes.
- Older packets keep the owner they recorded when they were written. The registry holds the current one.

## Reproduce

```sh
python3 research/work-items/RE-009-i3910-storage-owner-audit/audit.py --check
python3 tools/run_tests.py --only tests/test_storage_owner_audit_3910_115.py
```

`registered.txt` pins the 147 starts: 126 from the first pass and 21 that the exact-copy registration added
before this landed. `allocated.tsv` holds the 93 allocated functions. `offline.log` is the output of
`--check` after the registry change. Rows in `audit.tsv` with state `registered` and another owner than
`storage` are the corrected windows.
