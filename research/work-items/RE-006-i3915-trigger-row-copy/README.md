# Copy of one stored trigger order with its order number (0x2427cf0)

- Component: orderbook; dependencies: none. Issue: #3915.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `818f520aaf`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type and function names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (672 bytes, 640 equal without masking) equals the function that rustc 1.95.0 emits for the harness. Its source is independent code.

| Node function | Bytes | Equal without masking | Relocation fields |
| --- | ---: | ---: | ---: |
| `0x2427cf0` | 672 | 640 | 8 |

The source is `harness/src/orders.rs::trigger_row`. In the node 0x23502e0 and 0x23537f0 call it for every entry of the order map when they
collect the trigger orders by order number.

What the node code shows:

- Arguments: result pointer, an unused reference, the order number and the stored order.
- Only a stored order with tag 2 gives a row; for every other tag the result is none (2 at +8).
- The row is the order number, a copy of the order core at +8, then the trigger price at +0xc0 and two single-byte fields at +0xc8 and +0xc9.
- The core has two vectors: linked order numbers (8-byte elements) and, inside the optional builder record, 32-byte rows. Both are copied with an
  allocation of exactly the length and one memcpy, and without a check that the size computation overflows. The source form that gives this is
  `Vec::with_capacity(len)` followed by `extend_from_slice`; `Vec::clone` and `iter().copied().collect()` keep an overflow check
  (794 and 915 bytes, measured before the change described in the next point).
- The trigger is taken apart: price and flags are loaded as separate values. Copying it whole gives one 16-byte move and 656 bytes.

Inferred: all names, and which of the two flag bytes means what.

## What is compared

Length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node to one address per
symbol; panic locations by file, line and column. `cases.json` holds the bindings, `records.json` every field. 6 corrupted inputs are rejected, 3 kinds
of corruption do not apply.

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `alloc[fdfd2bd8633a6659]::raw_vec::handle_error` | `0x141e264` | rustc 1.95.0 _RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error (foundation) | equal body |
| `_Unwind_Resume` | `0x63f0a50` | - | static or table |
| `_rjem_malloc` | `0x6355830` | tikv-jemalloc-sys (0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7) _rjem_malloc (foundation) | not compiled by this harness |
| `_rjem_sdallocx` | `0x635de30` | tikv-jemalloc-sys (0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7) _rjem_sdallocx (foundation) | not compiled by this harness |
| `memcpy` | `memcpy` | - | import |

"different body" and "not compiled by this harness" mean that the callee is tied to the node only by its place in the caller.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 and the locked crates present:

```sh
python3 -B research/work-items/RE-006-i3915-trigger-row-copy/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
