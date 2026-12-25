# RE-009 · Checkpoint value to live state, node #115

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison only. Partial evidence for
#3923 (abci); no gate change.

## Question

RE-016-state-materialize-3c2e860-115 and RE-008-fam-a-order-decoders describe what 0x3c2e860 and its callee 0x434b9f0
move. Which Rust source compiles to them?

## Result

| Function | Bytes | Equal before linking | Relocations | Source |
| --- | ---: | ---: | ---: | --- |
| 0x3c2e860 | 3,067 | 2,960 | 34 | [exchange_restore.rs](exchange_restore.rs) `restore` |
| 0x434b9f0 | 933 | 868 | 20 | [evm_restore.rs](evm_restore.rs) `restore` |
| 0x3d44cc0 | 778 | 747 | 9 | `visit_seq` of a 32-byte value over MessagePack, unchanged from RE-008-fam-a-order-decoders |

**0x3c2e860** takes the reader's `Exchange` (0x27a8 bytes) apart field by field, passes `hyper_evm`, the selected
checkpoint and the database home to 0x434b9f0, and builds the live value. No other field is converted. The live
`hyper_evm` is 0x26d8 bytes instead of 0xbb8.

**0x434b9f0** takes `HyperEvm` apart. `state2` is rebuilt: 0x38b3830 prepares the home, 0x44681e0 restores the
checkpoint into it with mode 1, 0x38b3ad0 opens the hub without a cache override, and the table loader (through slot
0x64e9528, 0x38c2690) returns 0x1b20 bytes with mode 0. The block hash map is stored behind them. The other fourteen
fields move over unchanged. The checkpoint's string is freed after the tables are loaded.

## What the match depends on

* `OwnedSet` and `Tree` ([derive.py](derive.py)): sets and the large side of `L1Map` are freed by a wrapper's own `Drop`.
  The target copies `disabled_precompiles` and `disabled_core_writer_actions` to the stack for cleanup instead of
  using them in place, which LLVM does when it cannot see that the drop only reads its argument. `Tree` is the
  finding of RE-009-node115-owned-tree-map-readers. With bare sets and maps (`plain`) neither restore function matches.
* Binding order in 0x3c2e860: the two funding guards and the boxed value at +0x2758 are read first, but that value is
  dropped first in cleanup, which is the place of the last binding. The source binds it early and rebinds it.
* `disabled_precompiles` has a key type of its own. With the key type of `Locus::qus` its drop is imported and the set
  stays in place.

## What is checked

Each window is one complete `.eh_frame` range and a compiled function of the same length. [census.py](census.py) uses
the comparison of RE-002-node115-serde-family-b: every byte outside a relocation field is equal, calls land on function
starts, constants and strings are equal, and jump tables send each index to the same offset. A flipped byte outside
the fields is refused in each window. Two separate clean builds give the same bodies; the `plain` build gives only
0x3d44cc0. Output: [offline.log](offline.log).

## Limits

* The names of called helpers are not proved. In 0x3c2e860, 9 of the 29 field drops compile to another length than
  the target's callee: 0x3d13b50, 0x3cf0d60, 0x3cee050, 0x3d11430, 0x3cfc3b0, 0x3d0df30, 0x3d098a0, 0x3d09390 and
  0x3d0d280. The calls agree in number, order and argument.
* `restore_evm`, `callees::*`, `evm_restore_tables`, `HyperEvmLive`, `Hub`, `OwnedHome` and `Tables` are stand-ins for size,
  signature and ownership. `Tables` has a niche as wide as that of an `Option<u64>`, inferred only from the field order
  of the live value.
* The wrappers and the binding order are inferences. Another source with the same visible effect is possible.
* The type of `unread_4278` is only known to be an optional box with a vtable.
* Relocation fields are not filled, so this is not a link or whole-node result.

## Replay

    p=research/work-items/RE-009-node115-live-state-restore
    JOBS=5 bash $p/build.sh OUT                              # offline, vendored crates, about 4 minutes
    python3 -B $p/census.py --verify OUT/exchange,OUT/evm
    JOBS=5 bash $p/build.sh PLAIN plain                      # control
    python3 -B $p/census.py --control PLAIN/exchange,PLAIN/evm
    python3 -B $p/census.py --verify                         # saved bodies only
    (cd $p && sha256sum -c MANIFEST.sha256)

The final link of the harness fails, because it only declares its allocator symbols; the compared objects exist before
that step.
