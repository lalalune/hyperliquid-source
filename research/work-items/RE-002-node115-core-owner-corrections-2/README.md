# RE-002 node 115: rust-core owner corrections 2 (std closure shims tagged core)

Lead review for issue 11390. Three registered node 115 windows (90 bytes, 30 each) in `foundation-alt-indexmap-dupkey-wave1.json`
carry `dependency` rust-core. Their v0 symbol is the `FnOnce::call_once` vtable shim of the closure that
`std::sync::Once::call_once` builds around the `std::rt::cleanup` closure. This packet retags them `rust-std`. No extent, body,
relocation, label or credit count changes; only the per-dependency split moves 90 bytes from rust-core to rust-std.

### Rule

A window belongs to the crate that defines the function item its recorded symbol names (RE-002-node115-alloc-owner-corrections-2).
A symbol of the form `_RNS...NvYNC(path)` is the shim of `(closure) as FnOnce :: call_once`. rustc emits the FnOnce impl of a closure
with the closure, so the owner is the crate at the root of the closure path: `std` (`NtNtCs..._3std4sync4once`) for all three.
alloc corrections 5 left `Y` paths out as provided trait methods; a closure shim is not one, because no other crate can define
the impl for a closure type. RE-001-node115-function-owners `owners.tsv.gz` gives all three `sysroot:std`.

| Window | Bytes |
| --- | ---: |
| `0x5c823d0` | 30 |
| `0x5c823f0` | 30 |
| `0x5c82420` | 30 |

The packet census (RE-001-node115-alt-indexmap-dupkey-visitors/census.json) still records the old tag. It is the input record of
that packet, and its verify.py does not read the tag; the registry is the shard.

### Reproduce

    python3 research/work-items/RE-002-node115-core-owner-corrections-2/correct.py --scan
    python3 research/work-items/RE-002-node115-core-owner-corrections-2/correct.py
    python3 tools/run_tests.py --only tests/test_core_owner_corrections_2_115.py

`--scan` lists rust-core windows whose label is a closure FnOnce shim of a closure outside core. The pre-change list is
[scan.tsv](scan.tsv); it is empty after the change. [offline.log](offline.log) holds the before, apply and after runs.
