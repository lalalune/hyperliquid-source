# RE-002: node #115 std rows 0x22f3160 and 0x29aef60 are revm-database 41.0.0 instances (match outside relocations, #11390)

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Claim status: observation. Static analysis and own rustc 1.95.0 builds; the captured binary is never run.

## Result

The two remaining std rows of issue #11390 were unmatched same-extent candidates from alloy/revm 43 harnesses.
Their candidates had the right instructions in the wrong order (RE-002-node115-i11390-schedule-order). Both direct
callers of `0x29aef60` (+0x88e and +0xbdb of `0x2950340`) lie in the revm-database 41.0.0
`CacheDB<&EvmDb>::commit` window. The build of
[RE-011-i3922-cache-db-commit-basic](../RE-011-i3922-cache-db-commit-basic) (variant b) that matched that caller also
emits both functions with the node's order. [offline.log](offline.log):

| Window | Bytes | Equal outside relocation fields | Fields | Field results | LSDA rows |
| --- | ---: | ---: | ---: | --- | ---: |
| `0x22f3160` `Once::call_once_force` closure of `OnceLock<revm_bytecode::Bytecode>::initialize` (`Bytecode::default_ref`) | 535 | 471 / 471 | 16 | 14 equal, 2 open | 6 |
| `0x29aef60` `HashMap Entry<Address, revm_database::DbAccount>::or_default` | 766 | 706 / 706 | 15 | 11 equal, 4 open | 4 |

"open" means an import with no compiled body in the build: `_rjem_malloc`, `_Unwind_Resume`, and the foldhash
per-hasher seed and global seed store. Every other field resolves to the expected #115 function or data object
(the checker of the RE-011 packet: whole FDE and LSDA, relocation targets through the node graph, a flipped opcode,
a flipped byte in each referenced data object, an omitted relocation field). Two independent builds give the same bodies.

The windows keep their ids and extents (`node115-i3929-hse2-22f3160`, `node115-i3929-hse2-29aef60`). Their labels,
sources and evidence now point here; the dependency stays `rust-std`, since both bodies are std generics, and the
component stays `foundation`.

## Why the earlier candidates were off

- `0x29aef60`: the alloy harness instantiated the same std function for other revm 43 types. #115 copies the
  20-byte `Address` key as u32 then 16 bytes; that candidate copied in the other order.
- `0x22f3160`: this build has two copies of the closure. The one in the `evm_rpc_api` crate has #115's order. The one
  codegened in the `revm_database` crate differs in 28 bytes around +0xec, the same two store pairs the
  schedule-order packet found swapped.

## Build note (rust-src)

[build.sh](build.sh) is the RE-011 build script, variant b, plus
`--remap-path-prefix=$(rustc +1.95.0 --print sysroot)/lib/rustlib/src/rust=/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860`.
Without it, rustc on this toolchain (rust-src installed) names std sources by the toolchain path. Then the two
`std/src/sync/once.rs` and `std/sys/sync/once/futex.rs` Location records used by `0x22f3160` no longer equal #115's,
and the checker rejects the closure (logged during this work, not committed). `0x29aef60` has no Location reference.

## Related packets

[RE-002-node115-partial-window-reasons](../RE-002-node115-partial-window-reasons) gave written reasons for these two
rows as partial windows; this packet supersedes them for these rows. Its verify.py reads window ids that later packets
replaced, so it already failed on main before this change (`KeyError: node115-i3929-hse2-144dd50`).

## Reproduce

```sh
P=research/work-items/RE-002-node115-i11390-std-or-default
(cd $P && sha256sum -c MANIFEST.sha256)
D=$(mktemp -d) && (cd $D && bash $OLDPWD/$P/build.sh a && bash $OLDPWD/$P/build.sh b)
python3 $P/check.py $D/a $D/b
python3 tools/run_tests.py --only tests/test_node115_i11390_std_or_default.py
```
