# RE-002 #11390: flat-map collector, slice-error Debug and a counter read (4 FDEs, 2,957 B)

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- Toolchain: rustc 1.95.0, edition 2021/2024, opt-level 3, overflow checks, ThinLTO, vendored path crates only.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names.

| Window | Bytes | Function | Dependency | Build |
| --- | ---: | --- | --- | --- |
| `0x5b793c0..0x5b796a4` | 740 | `Vec<Item>::from_iter` over a `FlatMap` of 0x510-byte records | rust-alloc | `flat`, 4 units |
| `0x5acf4d0..0x5acf65e` | 398 | `<FlatMap<..> as Iterator>::next` of that collector | rust-core | `flat`, 4 units |
| `0x46dd140..0x46dd263` | 291 | `<&core::array::TryFromSliceError as Debug>::fmt` | rust-core | `slice`, 3 units |
| `0x4fc1660..0x4fc1c58` | 1,528 | profiled read closure that clones an `Arc<AtomicU64>` | first-party | `lock`, 16 units |

Every body is a complete FDE, equal outside its relocation fields, with an equal unwind program and exception table.
Every relocation field is resolved in the node and bound to one address per symbol (`cases.json`, `records.json`).

## Observations

- `0x5b793c0` and `0x5acf4d0` are the second copy of the collector in
  [RE-010-i3919-exchange-flat-collect-23616f0](../RE-010-i3919-exchange-flat-collect-23616f0/README.md). That packet noted
  740 bytes at 4 to 16 units; this copy is that form. Its harness is used unchanged. The callers are `0x5589950` and `0x558a600`.
- `0x46dd140` is called from both copies of the `Eip712Error` Debug function (`0x4307640`, `0x3fb6450`) with the address of a
  reference. It keeps the formatter's writer in a register across `Formatter::pad`.
- `0x4fc1660` equals the read at `0x2a59e90` except for three displacements: the pointer is at lock+0xb08 and the enable byte at
  lock+0xb20. The state is thus 0x470 bytes with the pointer at +0x458. The slow release path is `0x5a8c0f0`, registered as
  `Arc<AtomicU64>::drop_slow`; four sites call it through the GOT. The only caller is the lock scope `0x4f1b280`.

## What decides the bytes

- `0x46dd140`: an error type in the final crate gives 293 or 296 bytes, one unit there 304. In a library crate with 1 to 3 units,
  printed with both `{}` and `{:?}`, it gives 291; with 4 to 16 units, 296. Unit counts are build devices.
- `0x4fc1660`: the counter must also be released in a library crate, otherwise the four release calls are direct (1,524 bytes).

## Limits

- Record, item, state and lock names are stand-ins; `slice/errors` is not `Eip712Error`, only an enum with the same use of core.
- `0x4fc1660` is first-party. It is outside the sysroot scope of #11390 and is registered here because its harness was at hand.
- Bodies are unlinked: destinations are checked, not placed. No gate changes.

## Reproduce

    python3 -B research/work-items/RE-002-i11390-sysroot-dec25-w2/verify.py --rebuild --controls
    python3 -m unittest tests/test_sysroot_i11390_dec25_w2_115.py

[offline.log](offline.log) is one of two clean runs at different paths, each with an empty `CARGO_HOME`; both logs are equal.
