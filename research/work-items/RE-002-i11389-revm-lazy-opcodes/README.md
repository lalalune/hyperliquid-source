# RE-002 #11389 · revm opcode handlers with a lazy local context

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Dependency-tagged (`component: evm`, `dependency: vendored-crates`); no first-party credit.

## Result

22 complete `.eh_frame` `.text` FDEs (9,840 bytes, 9,181 raw-equal) match 13 compiled bodies of
unmodified [revm-interpreter 41.0.0](https://crates.io/crates/revm-interpreter/41.0.0) opcode handlers in
every byte outside 4-byte relocation fields. The relocation fields stay masked; none were filled from
the target. Shard: `research/byte-windows/dep-revm-lazy-opcodes.json`, ids `node115-revm-lazy-*`.

| Handler | Opcode | FDEs in node #115 |
|---|---|---|
| arithmetic::exp | 0x0a | 0x432d1d0 |
| system::calldatacopy | 0x37 | 0x4333c10, 0x4f05710 |
| system::codecopy | 0x39 | 0x43343e0, 0x4f05ee0 |
| system::returndatacopy | 0x3e | 0x4334000, 0x4f05b00 |
| memory::mload | 0x51 | 0x4333850, 0x4f05350 |
| memory::mstore | 0x52 | 0x43339f0, 0x4f054f0 |
| memory::mstore8 | 0x53 | 0x4333b20, 0x4f05620 |
| memory::mcopy | 0x5e | 0x4333630, 0x4f05130 |
| contract::call (CALL, CALLCODE, DELEGATECALL, STATICCALL) | 0xf1, 0xf2, 0xf4, 0xfa | 0x4f06e80, 0x4f07170, 0x4f06950, 0x4f06bf0 |
| control::revert | 0xfd | 0x29996d0, 0x4335ad0, 0x546c310 |

Each FDE is the target of a RELATIVE relocation in the opcode slot of one or more of the five
instruction tables (0x6441210, 0x6441f00, 0x6485ef8, 0x6486c60, 0x649eea0), and the compiled
symbol names the same handler. The 0x433xxxx and 0x4f05xxx copies of a handler compare equal to the
same compiled body; their call and data targets lie in different places, which the masked fields allow.

## What made the difference (observation)

The [Wave 18 harness](../RE-002-node115-revm-alloy-wave18-census/) already emitted these handlers at
the right lengths, but each read the host gas parameters at +0x270 (stock `Context`) or +0x3f0 where
the node reads +0x250. [RE-002-node115-revm-chainid-layout](../RE-002-node115-revm-chainid-layout/) found
that a 24-byte local context (lazily created memory buffer plus a boxed error string) moves the
configuration 0x20 bytes forward. This packet adds that `LazyLocal` to the Wave 18 harness, runs a
mainnet EVM over it (`lazy_evm` in `harness/lib_revm/src/lib.rs`, with `CacheDB<EmptyDB>` and
`EmptyDB`), and the instruction table built for that context supplies the bodies.
The 66 same-name, same-length bodies built for the other contexts in the same harness all fail.
`LazyLocal` is a comparison context, not a claim about the private types of node #115.

## Not reproduced (unknowns)

SLT, SGT, SHL, SHR, SAR (the node compares U256 with a sub/sbb borrow chain where ruint 1.18.0
compares limbs, so the ruint release probably differs), SLOAD, TSTORE, BLOCK#, MULMOD, SIGNEXTEND,
KECCAK256, EXTCODECOPY, SSTORE and SELFBALANCE (5 bytes differ) remain open, as do the CALL handlers
of the 0x6485ef8 tables.

## Reproduce

Rust 1.95.0, Python 3.11+, the offline crate cache (revm 41.0.0 crates as locked in `harness/Cargo.lock`).

```sh
p=research/work-items/RE-002-i11389-revm-lazy-opcodes
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/census.py
sh $p/build.sh "$TMPDIR/b1"
python3 -B $p/census.py --rebuild "$TMPDIR/b1/x86_64-unknown-linux-gnu/release/deps"
python3 tools/run_tests.py --only tests/test_dep_revm_lazy_opcodes_115.py
```

The first census call recomputes every result from `bodies.bin` and the target; the build takes about
two minutes. `offline.log` holds the commands and outputs behind every number above (two clean builds,
generation, rebuild check, overlap check). Upstream code keeps its MIT license
(`REVM-INTERPRETER-LICENSE-MIT`); the harness additions and scripts are MIT.
