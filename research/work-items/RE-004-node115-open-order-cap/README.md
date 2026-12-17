# RE-004 · Open-order cap 0x2a82220 · #3913

Target Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static inspection and own Rust builds only; the node is never executed.

## Claim

The full `.text` FDE 0x2a82220..0x2a825b2 (914 B) **matches** the Rust function
`check_open_order_cap` in [open_order_cap.rs](../../../src/node115-fees/src/open_order_cap.rs)
outside 27 relocation fields: 808/914 bytes are raw-equal and every remaining byte
lies in a four-byte PC32, PLT32 or GOTPCREL field. Each field resolves to the
destination listed below (checked against the target displacement). One new
fees window is registered (`node115-fees-open-order-cap-2a82220` in
`research/byte-windows/fp-fees.json`); it was not registered before.

Build: `rustc +1.95.0 --crate-type=lib --edition=2021 --emit=obj -Copt-level=3 -Coverflow-checks=on`
on the single source file. Two builds are byte-identical. All 914 one-bit
corruptions of the target body are rejected by the comparison.

## Observations (from the bytes)

| Field | Destination |
|---|---|
| count lookup (direct call) | 0x2a8a770, row word +0x20 |
| all-ones mask constant | 0x453b70 (equal to the compiled constant pool entry) |
| flat-cap predicate (GOT) | slot 0x64e5ae8 -> 0x421a520 |
| perp row lookup, lazy default, Once | 0x4716be0, 0x64fda80 (flag +120), 0x648c498/0x648c4c0, slot 0x64df9f0 |
| spot row lookup, lazy default, Once | 0x4716cc0, 0x64fd958 (flag +80), 0x6476b20/0x6476b48, slot 0x64df9f0 |
| overflow hook (GOT) | slot 0x64e4ea8 -> 0x4524e40; Locations 0x6493948 (twice, impl_ntl.rs 682:1), 0x6492e68 (scaled_vlm.rs 16:21), 0x6483fe0 (raw_vlm.rs 17:21) |

The body is the open-order cap whose semantics were already reconstructed for the
siblings 0x5495210/0x5495680 in `fees-open-order-threshold-115`; here the count
lookup is out of line and the compact user volume fold (0x2a8ae60, matched in
`RE-004-node115-volume-folds`) is inlined. The return is a 24-byte
`Result<(), OrderError>` whose head word is 0x800000000000001b (pass) or
0x8000000000000018 (reject).

## Inferences (needed by the build, not proven by the bytes alone)

- The actor is reached through a mutable borrow. With a shared borrow rustc 1.95
  MIR jump threading duplicates the count lookup per actor variant (994 B).
- The early pass tests (`count < 1000`, agent exemption byte +0xb8, all-ones key)
  form one `||` condition. Written as three separate early returns the body is
  914 B but differs in 3 non-relocation bytes at +183, +184 and +186 (branch polarity of the
  agent +0xa0 test).
- The perp lookup takes its key without the compiler seeing it as unread (the
  target callee 0x4716be0 sits in another codegen unit). The stand-in captures the key with
  `black_box`; without it the per-iteration key copy disappears (886 B).
- `open_row` and the row/agent/order structs are stand-ins that keep only the
  offsets the body reads. Names are descriptive, not recovered.

## Unknowns and limits

The callee bodies (0x2a8a770, 0x421a520, 0x4716be0, 0x4716cc0) are not
claimed. Callers of 0x2a82220 are not examined. The meaning of the agent
bytes +0xa0/+0xb8 and order bytes +0x19/+0x31 is taken from the sibling packet.

## Reproduce

```sh
python3 research/work-items/RE-004-node115-open-order-cap/verify.py
python3 research/work-items/RE-004-node115-open-order-cap/negative.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-fees/Cargo.toml open_order_cap
python3 -m unittest tests.test_fee_open_order_cap_115
```

[offline.log](offline.log) holds these commands and their outputs.
