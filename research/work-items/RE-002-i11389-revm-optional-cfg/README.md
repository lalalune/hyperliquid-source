# RE-002 #11389 · revm LOG and TSTORE handlers with the optional configuration features

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Dependency-tagged (`component: evm`, `dependency: vendored-crates`); no first-party credit.

## Result

11 complete `.eh_frame` `.text` FDEs (10,822 bytes, 10,046 raw-equal) match 6 compiled bodies of
unmodified [revm-interpreter 41.0.0](https://crates.io/crates/revm-interpreter/41.0.0) opcode handlers in
every byte outside 4-byte relocation fields. The relocation fields stay masked; none were filled from
the target. Shard: `research/byte-windows/dep-revm-optional-cfg.json`, ids `node115-revm-optcfg-*`.

| Handler | Opcode | FDEs in node #115 |
|---|---|---|
| host::log::<0> | 0xa0 | 0x4330700, 0x4f02c40 |
| host::log::<1> | 0xa1 | 0x432fdf0, 0x4f03d70 |
| host::log::<2> | 0xa2 | 0x432f9a0, 0x4f03460 |
| host::log::<3> | 0xa3 | 0x43309e0, 0x4f038b0 |
| host::log::<4> | 0xa4 | 0x43301c0, 0x4f02f20 |
| host::tstore | 0x5d | 0x4f04dd0 |

Each FDE is the target of a RELATIVE relocation in the opcode slot of one or more instruction tables
(0x6485ef8 and 0x6486c60 for the 0x43xxxxx copies, 0x649eea0 for the 0x4f0xxxx copies), and the compiled
symbol names the same handler. The two copies of each LOG handler compare equal to the same compiled body;
their call and data targets differ, which the masked fields allow.

## What made the difference (observations)

The harness is the one of [RE-002-i11389-revm-lazy-opcodes](../RE-002-i11389-revm-lazy-opcodes/) with two changes:

1. **revm features** `optional_balance_check`, `optional_block_gas_limit`, `optional_eip3541`, `optional_eip3607`,
   `optional_eip7623`, `optional_no_base_fee`, `optional_priority_fee_check`, `optional_fee_charge`. They add
   bool fields to `CfgEnv`. In the node, TSTORE passes the journal at context +0x270 while the gas parameters stay at
   +0x250 (they matched at +0x250 in the earlier packet). The lazy context without the features puts the journal at
   +0x268. The layout probe `harness/lib_revm/examples/layout.rs` (`offset_of!` over the lazy `Context`; an
   example, so `build.sh` does not compile it) prints cfg 0x200, gas parameters 0x250 and journal 0x270 with the
   features on, and journal 0x268 without them (`offline.log`).
2. **bytes 1.11.1** (the release that `RE-002-node115-data-objects/versions.tsv` fits) instead of 1.12.2. The LOG
   handlers inline `Bytes::from(Vec<u8>)`; with 1.12.2 the promotable-vtable choice is a branch (LOG0 724 bytes),
   with 1.11.1 it is a `cmov` pair as in the node (725 bytes).

## Unknowns

- Which subset of the eight optional features the node enables. These bodies only show that `CfgEnv` is 8 bytes
  larger than without any of them; other handler code (transaction validation) would tell the subsets apart.
- The CALLDATACOPY, CODECOPY and RETURNDATACOPY bodies of this build no longer match the node, while the earlier
  packet's build (no features, bytes 1.12.2) matches them. The cause is not established. Those windows stay with
  the earlier packet.
- The 0x433xxxx TSTORE (0x4331640, 150 bytes, different register allocation), TLOAD, SLOAD, SSTORE, EXTCODECOPY,
  SELFDESTRUCT, BLOCKHASH and CREATE/CREATE2 handlers remain open. CREATE (0x4f07ae0, 1,442 bytes) has a
  same-length body in this build that is not relocation-qualified (1,330 raw-equal bytes).

## Reproduce

Rust 1.95.0, Python 3.11+, the offline crate cache (crates as locked in `harness/Cargo.lock`).

```sh
p=research/work-items/RE-002-i11389-revm-optional-cfg
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/census.py
sh $p/build.sh "$TMPDIR/b1"
python3 -B $p/census.py --rebuild "$TMPDIR/b1/x86_64-unknown-linux-gnu/release/deps"
python3 tools/run_tests.py --only tests/test_dep_revm_optional_cfg_115.py
```

`offline.log` holds the commands and outputs behind every number above.
The harness is MIT; revm-interpreter is MIT (`REVM-INTERPRETER-LICENSE-MIT`).
