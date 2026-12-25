# 0x3d0c700: drop glue of the 9,944-byte EVM root, second instance

Rust-core part p06 (issue 11390). Linux x86-64 node 115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Result

| Window | Bytes | Raw equal | Relocation fields | Other bytes |
| --- | ---: | ---: | ---: | ---: |
| 0x3d0c700..0x3d0cb0b | 1035 | 896 | 38 (21 function, 15 GOT, 2 data) | 0 |

The rebuilt `core::ptr::drop_in_place::<Engine>` has the length of the
node 115 FDE and equals it at every byte outside its 38 relocation
fields (`census.py --verify`, see [offline.log](offline.log)). This
packet registers one window, `node115-rcp06-evm-state-drop-3d0c700`,
tagged `foundation` / `rust-core`: it is compiler drop glue.

## Types

The types are layout stand-ins, not recovered names. The model is
the `Engine` of [RE-001-node115-record-drops](../RE-001-node115-record-drops/engine.rs)
(MIT), which already matched the other instance of this drop, 0x5635bb0
(827 B). The `record.rs`, `engine.rs` and `dep.rs` of that packet are copied
into [harness/src/main.rs](harness/src/main.rs) and
[harness/dep/src/lib.rs](harness/dep/src/lib.rs). Every field offset of
0x3d0c700 agrees with that model: tables at 0, 0x908 and 0x1210, hub
`Arc` at 0x1b18, history at 0x1b20, block at 0x1b40 (Bytes at 0x1b80,
body at 0x1e70), contexts at 0x1ec8 and 0x2278, vectors at 0x2628 and
0x2640, token queue at 0x2658, transfers at 0x2678 and disabled set at
0x2698.

Observed in node 115: 0x5635bb0 calls the 465-byte record drop for
the first 0x1b40 bytes, while 0x3d0c700 inlines that record and calls
the three 139-byte table drops 0x3cf05f0, 0x3cf0290 and 0x3cf2520.
Each of those has exactly one other caller (0x3c27f30, 0x3c284f0,
0x3c28210). 0x3d0c700 is called from 0x3d14c80 (the drop of the
0x42c8-byte state).

## Build devices

These are build devices, not claims about the node's source:

- `drop_accounts`, `drop_contracts` and `drop_storage` give each table
  drop a second caller, as the node has. Without them the first table
  drop is inlined (258 against 236 instructions).
- The external releases of record-drops (`flush`, `release`,
  `release_context`, `release_body`) are defined in the `dep` crate and
  can panic. With stubs that cannot unwind, the two context drops are
  plain calls, and three landing pads and one `panic_in_cleanup` call
  are missing (229 against 236 instructions).
- `dep` holds `Arc<Hub>`, so the slow path of the hub is a GOT call from the
  main crate, as at 0x3d0c73f and 0x3d0ca00 (slot 0x64e6ec8, target
  0x457c3f0).

The two negative builds were exploration runs. Their instruction counts
come from capstone listings that are not committed, so they are notes,
not evidence.

Toolchain: Rust 1.95.0, bytes 1.11.1 and tikv-jemallocator 0.6.0 from
the vendored sources, opt-level 3, 16 codegen units, thin LTO,
overflow checks, `CARGO_INCREMENTAL=0`.

Open: the real type and field names, the table, block body and context
releases (opaque here), and the trailing copy fields after 0x26b0.

## Reproduce

From the repository root:

    p=research/work-items/RE-001-node115-rust-core-p06-evm-state-drop
    $p/build.sh $TMPDIR/esb
    python3 $p/census.py --write $TMPDIR/esb/release/deps
    python3 $p/census.py --verify --rebuild $TMPDIR/esb/release/deps
    (cd $p && sha256sum -c MANIFEST.sha256)
