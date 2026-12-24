# RE-012 #3927, dec24 wave 7: the VisorTimeLock sequence decoder and a map Debug formatter (2 FDEs, 1,241 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run.
- Result: every byte outside the relocation fields is equal over the complete `.eh_frame` FDE at each address, and the
  unwind records are equal.

| Key | #115 start | Bytes | Attribution | Compiled function |
| --- | --- | ---: | --- | --- |
| `time_lock` | `0x4847fc0` | 913 | node-runtime, first-party | derived `visit_seq` of `VisorTimeLock` over a byte sequence |
| `map_debug` | `0x4d9a8d0` | 328 | foundation, `rust-core` | `Debug` of a reference to the small-or-large map, 24-byte rows |

`time_lock` is the derived impl of a node-runtime type: it loads the expected-value slot `0x649a178`, which reads
"struct VisorTimeLock with 4 elements". `map_debug` is tagged like the other `&L1Map` formatters. Its row iterator
`0x50ed9e0` was matched by `RE-001-i11390-p03-l1map-debug-map-rows` and is not claimed again.

## Observed

- `VisorTimeLock` in memory: 32-byte hash +0, time +0x20 (12 bytes), two bools +0x2c and +0x2d.
- Elements are read in the order time, hash, bool, bool. A missing time, hash or first bool is an invalid-length error
  with 0, 1 or 2. A missing last bool gives false.
- The hash is read through the impl-serde length-checked visitor with an exact length of 32 (`0x4e1ff60`). The model
  with `ExpectedLen::Exact` on a 32-byte buffer is equal.
- The error type is 32 bytes with success tag 9, which is the size and tag of rmp-serde's decode error.
- The function is the instance for a sequence of single bytes, which rmp-serde uses for binary data. A real record has
  no such encoding: the time element rejects a u8. So it is reachable in code, but not a normal decode path.

## Inferred, not established

- Field names other than the type name come from the existing reconstruction in `src/node-runtime`; this function does
  not contain them.
- `src/node-runtime/src/time_lock/monitor.rs` reads the hash with its own helper instead of impl-serde. The accepted
  JSON was studied there separately; this packet does not change it.
- Row key and value types of `map_debug` are placeholders (8 and 16 bytes).

## Checks

`verify.py` checks the target digest, that each window is one complete FDE, equality outside relocation fields, that
each direct call lands on an FDE start or in the PLT, that referents and destinations correspond one to one, and the
type-name and map strings in #115. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and requires
the committed bodies. It also compares the unwind records. `--self-test` rejects one flipped bit at every byte outside
the relocation fields plus six structural corruptions per window. See [offline.log](offline.log).

`bodies.bin` keeps relocation fields zero. Their destinations in `records.json` are decoded from #115 operands, so
they are observations, not output of the build. Every dependency is a path to a crate already vendored under `src/`.
The lockfile has no registry entry.

    python3 research/work-items/RE-012-i3927-node-runtime-dec24-wave7/verify.py --rebuild --self-test
    python3 -m unittest tests.test_node_runtime_i3927_dec24_wave7_115
