# Node #115: EVM hardfork activation checks (0x4523b40-0x45244bd) matched from Rust source

Eight 301 B bodies at 0x4523b40 are alloy-hardforks default `EthereumHardforks` methods
(`is_berlin/london/istanbul/byzantium/homestead/petersburg/spurious_dragon/tangerine_whistle_active_at_block`)
monomorphised over the node chain spec. That spec keeps its forks in a `BTreeMap` keyed by fork name whose
values are *optional* fork conditions, and `src/main.rs` implements the one required method as

```rust
self.spec.forks.get(fork.name()).copied().flatten().unwrap_or_default()
```

Built with rustc 1.95.0 (ThinLTO, 256 codegen units, overflow checks, tikv-jemallocator 0.6.0,
alloy-hardforks 0.4.4), each method is 301 B and equal to its #115 body outside 2 relocation fields.
`match.py` binds both in every body: the fork name in `.rodata` (compared byte for byte with the rebuilt
constant) and the `bcmp` GOT slot. `rebuilt.bin` holds the objects as compiled; no field is filled from
the target.

| Target | Method |
| --- | --- |
| 0x4523b40 | `is_berlin_active_at_block` |
| 0x4523c70 | `is_london_active_at_block` |
| 0x4523da0 | `is_istanbul_active_at_block` |
| 0x4523ed0 | `is_byzantium_active_at_block` |
| 0x4524000 | `is_homestead_active_at_block` |
| 0x4524130 | `is_petersburg_active_at_block` |
| 0x4524260 | `is_spurious_dragon_active_at_block` |
| 0x4524390 | `is_tangerine_whistle_active_at_block` |

The windows are registered under `evm` with dependency `vendored-crates`: the method bodies are
upstream trait defaults, and only the inlined map lookup is node code.

## Limits

- `Spec`, `Node` and the padding are stand-ins. The bytes show the map two pointer hops from `self` at
  offset 0x738, `&'static str` keys (fork names) and 56-byte `Option<ForkCondition>` values (tag 6 is
  `None`). The exact alloy-hardforks version is not fixed by these bodies: the plain-map variant gave the
  same bytes with 0.2.13, 0.3.5, 0.4.0, 0.4.4 and 0.4.12 (scratch run, not logged here).
- `controls.py`: a map of plain `ForkCondition` values (293 B), and the same with an
  `is_some_and` override of `is_ethereum_fork_active_at_block` (301 B, different tag test), do not match.

## Reproduce

    ./build.sh OUT                 # prints OUT/release/deps
    python3 match.py --object OUT/release/deps
    python3 match.py --verify      # no build needed
    python3 controls.py SCRATCH

`offline.log` is the recorded output of these commands.
