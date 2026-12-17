# RE-005 Node #115 Unified `serialization` Mapped Inventory

- **Target binary:** `artifacts/node/115/hl-node` (parsed as data, never executed)
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `serialization` (acceptance issue #3907, audit #3929; identity gate open)
- **Claim status:** Observation for `.eh_frame` FDE extents, data tables and static `E8` call edges. Supports the `serialization` `mapped` gate only. `total_function_windows` for `identity` stays null pending attribution of the uncompared outbound callees.

## Evidence

Change types: non-ui

Test results: [offline.log](offline.log) is the raw output of `verify.py --self-test`; `tests/test_serialization_mapped_inventory_115.py` runs the same check and the manifest check.

Proof of change: [verify.py](verify.py) re-derives the inventory from the target `.eh_frame`, the byte-window registry, `research/components.json`, the RE-001 location-ownership table and the RE-005 bincode-fork packets. It compares the result with [records.json](records.json) and [inventory.tsv](inventory.tsv), re-reads the data tables from the target, and rejects 7 corrupted copies.

## Purpose

`serialization` has a 19-FDE `bincode_fork` CGU, 4 varint slow-path FDEs and 181 registered windows, held in separate packets. None of them states that the set is complete. This packet unifies them, adds the monomorphized `bincode_fork` `Encode`/`Decode` FDEs found through panic `Location` references, and checks every extent against the target.

## Unified inventory

| Source | Count |
| --- | ---: |
| Registered `serialization` windows (every one is an exact FDE extent) | 181 (61,291 B) |
| `bincode_fork` CGU `0x1607c70..0x1609aaa` | 19 (7,575 B) |
| Varint slow-path FDEs `0x5822490`, `0x58225c0`, `0x5822700`, `0x5822710` | 4 (939 B) |
| Wave-2 `varint_encode_u64` `0x29360e0` | 1 (155 B) |
| `<[u64; 4] as Decode>::decode` `0x2cd7d90`, `0x5821540` (excluded from byte claims) | 2 (1,019 B) |
| Cross-CGU FDEs whose panic `Location` is in `z_forks/bincode-fork` | 100 (61,605 B): 11 standalone, 89 caller-crate composites |
| Cross-CGU windows matched in `RE-005-node115-bincode-fork-cross-cgu-identity` | 26 |
| FDEs RE-001 attributes only to `serialization` by `Location` | 91 |
| FDEs cited by address in the serialization crates and unowned or `serialization` | 49 |
| Uncompared FDEs strictly bracketed between serialization FDEs | 2 |
| **Serialization-owned distinct FDEs** (not registered to another component) | **209 (86,536 B)** |
| Boundary rows registered to another component (`consensus` 20, `transport` 8, `node-runtime` 4, `foundation` 1; `foundation` is the wave-2 `varint_encode_u64` `0x29360e0`) | 33 (22,628 B) |
| Boundary rows with no window, a `tokio` runtime composite (`0x26ff830`) | 1 (2,012 B) |
| **Unified distinct FDEs** | **243 (111,176 B)** |

Of the 209 owned FDEs, 181 hold a registered `serialization` window and 28 hold none. The 28 are the byte-match frontier for `identity`.

The three residuals bracketed in `RE-001-node115-identity-readiness` (`0x5821720`, `0x5821940`, `0x5821aa0`) are registered `serialization` windows and are checked.

## Data tables read from the target

- `.data.rel.ro` `0x6403308` and `.rodata` `0x46aa30`: the 13 `IntegerType` names `U8, U16, U32, U64, U128, Usize, I8, I16, I32, I64, I128, Isize, Reserved`.
- `.rodata` `0x46a86c`: the 18-arm `DecodeError` jump table into `0x16087c8..0x1608e22`.
- Relative relocations `0x64032c8 -> 0x1609960` and `0x64df4a0 -> 0x635de30` (jemalloc `sdallocx` GOT).

## Call graph

281 static `E8` edges stay inside the set. Edges leaving it reach registered windows of `consensus` (78), `foundation` (81), `node-runtime` (7) and `transport` (7), and 23 distinct callees that no window covers.

## Limits

- Superseded as a denominator by [the codec closure](../RE-005-node115-serialization-codec-closure/README.md)
  (2026-12-17), which finds the codecs by dataflow: 194 serialization functions. It also moves 38 of the
  registered windows counted here to their real owners. The counts above are this packet's original snapshot.

- An FDE in this inventory is not a byte match. The byte claims stay in the work items that registered the windows.
- The bracket rule finds uncompared FDEs between serialization FDEs. It does not prove that they belong to `serialization`.
- The 34 boundary rows reference `bincode_fork` panic `Location`s or `bincode_fork` symbols but are registered to, or used by, another component. They are listed so that the split is visible and are not counted as serialization-owned.
- No claim of full `.text` coverage or identity is made.

## Reproduce

```sh
python3 research/work-items/RE-005-node115-serialization-mapped-inventory/verify.py --self-test
python3 -m unittest tests.test_serialization_mapped_inventory_115
```
