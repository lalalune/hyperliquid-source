# RE-007 #3920 · Which open functions are exchange-state code with an inlined registry lookup

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: 128 unregistered functions (288,380 bytes) load a panic location of
`l1/src/dex_registry/` and no other first-party location. Are they registry
code? The [owned inventory](../RE-007-node115-dex-registry-owned-inventory/README.md)
left them unattributed. This packet narrows that set. It compares no bodies and
registers no window.

## Observations

Each registry vector has a fixed place in two state layouts:

| State | Clearinghouses pointer, length | Perp DEXes pointer, length |
|---|---|---|
| `St` | `+0x7c8`, `+0x7d0` | `+0x3ac8`, `+0x3ad0` |
| `St2` | `+0x1338`, `+0x1340` | `+0x4638`, `+0x4640` |

| Vector length read through | Functions | Bytes |
|---|---:|---:|
| `St` | 71 | 161,856 |
| `St2` | 47 | 111,314 |
| neither | 10 | 15,210 |

- No function of the 197 in the wider set reads lengths of both layouts.
- Control: 7 of 3,000 functions outside the registry list read one of the four
  length offsets, against 118 of 128 here.
- None of the 128 is called only from registered `dex-registry` windows.
- [ledger.json](ledger.json) lists every read with its address, the panic
  locations, and the direct callers with their own source files.

## Inference

A function that reads the vector at its offset inside the exchange state takes
that state, not the registry vector, as its argument. The 118 functions are
therefore exchange-state code that inlined the lookup, and their owner follows
from their callers. This is not proof of the original source file: a helper in
`dex_registry` could take the whole state.

Of the 10 others:

- `0x38e06a0` and `0x38e2e10` belong to `evm`. The read-precompile table at
  `0x646e4e0` holds them for addresses `0x0802` and `0x080f`.
- `0x4527670` fits a registry operation. It takes the clearinghouse vector, a DEX
  index and a user, and looks the user up in a map of that clearinghouse.
- The other six go to their callers. Two levels of callers, printed by
  `verify.py`: the `0x22b40c0` group steps iterators collected inside
  `0x2bdf8f0`, `0x54a9c70` and `0x54b66b0`, which cite `asset/pdi.rs` and
  `books.rs`. `0x2c425d0`, `0x2c44900` and `0x55a6f90` are called only by
  23 KB functions that cite `asset/pdi.rs`. `0x2bc0050` is called from
  `orderbook` code and from a function whose own caller cites `book/book/impl_insert_order.rs`.

So `0x4527670` is the only one of the 128 left as a registry operation.

## Limits

- Calls are found as direct `call`/`jmp` and GOT calls. Vtable and function
  pointer uses are not followed; `0x38e06a0` and `0x38e2e10` have no direct caller.
- Reads are matched by offset. The type of the base register is not proven.
- Registered windows with the same property keep their present owner. They are
  in the ledger for a later review.
- `total_function_windows` is not set. No gate change.

## Evidence

- Change types: non-ui
- Test results: [offline log](offline.log).
- Proof of change: `verify.py` derives the ledger from #115 and compares it.
- Runtime logs: static analysis only, no node execution.

```sh
python3 -B research/work-items/RE-007-node115-dex-registry-state-index-ledger/verify.py
```

Counts of open functions depend on the registry and fall as windows are added;
the ledger itself does not.
