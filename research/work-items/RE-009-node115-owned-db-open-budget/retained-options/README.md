# RE-009 storage #3910 · Retained cache cleanup across four DB callers

Target Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Independent Rust in `src/node115-owned-db-open/resources.rs`, with
object-only opaque Drop bindings and monomorphization in this packet.
Base revision in offline.log. No captured code runs.

## Evidence

Change types: non-ui

Proof of change: The EVM unwind study left DropOptionsRecord opaque.
The reference drop at 0x4534ac0 and the nested 0x452bc00 were already
compared in RE-009-node115-owned-native-open. Four additional pairs have
the same ordered releases and LSDA. The environment at +16 drops first,
then the cache at +24, then a block record gated at +0 and its nullable
cache at +8. If the first release unwinds, the pad at +111 still checks
the second. If the second unwinds, the pad at +106 skips it. Both call
the nested cleanup before resuming. Resource names are inferred from
the prior bindings at 0x64e2128 and 0x64e2120. The Rust type models
ownership, including the possibility of aliasing. Concrete aliases at
these callers remain unknown.

Test results: Run from repository root using the checked-in Cargo.lock
and rustc 1.95.0. Two builds agree on extracted bytes and relocations.
The Cargo tests include twelve presence combinations and an extra external
cache owner. The comparison checks 40 mutations across opcodes and every
relocation, and checks direct callers by decoding from FDE starts.

Runtime logs: offline.log records commands and test results. comparison.log records
versions, linked ELF VAs, raw bytes, relocations, hashes and differences.

## Proposed controller registrations

Use rust-core dependency attribution for these drop_in_place instances.
The four 161-byte outer starts and their 31-byte inner starts are:

| Outer | Inner | Direct outer xref |
|---|---|---|
| 0x230ddf0 | 0x22f96c0 | 0x23126bd |
| 0x2abad80 | 0x2a92d10 | 0x2ac6e26 |
| 0x2c9e5c0 | 0x2c81cb0 | 0x2ca9ea6 |
| 0x5a51180 | 0x5a39bf0 | 0x5a5a4f6 |

Raw equal 647/768 positions, 0/8 raw bodies, 8/8 relocation-qualified.
Only compiler-recorded four-byte PC-relative operands are resolved,
using the target GOT slot or direct VA and addend -4. No ignored bytes.
The four 36-byte exception tables also match raw, separate from text.
The synthetic handles let rustc emit the release paths without a native
link. Their own Arc slow paths differ in extent (107 versus 46 bytes)
and are excluded. The runtime destinations rely on the prior slot
identifications. No claim of linked equivalence or new gate. Next
resolve the slow-path codegen and the actual cache provenance per caller.

## Reproduce from repository root

```sh
q=research/work-items/RE-009-node115-owned-db-open-budget/retained-options
python3 "$q/replay.py" | diff - "$q/comparison.log"
cargo test --offline --locked --manifest-path src/node115-owned-db-open/Cargo.toml
```

The replay requires the local #115 FDE index in work/index, Capstone,
GNU binutils and rustc. All intermediate files are under work.
