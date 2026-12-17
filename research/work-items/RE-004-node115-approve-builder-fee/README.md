# RE-004 · #3913 · Builder fee approval

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
[Rust](src/lib.rs) over the published `indexmap` 2.10.0 and `tikv-jemallocator` 0.6.0. Static only.

## Evidence

Change types: non-ui

Proof of change: one complete first-party FDE.

| ELF VA | Bytes | Result |
| --- | ---: | --- |
| `0x3c1a510..0x3c1ae41` | 2,353 | 2,261/2,261 bytes outside 23 relocations equal, 2,270 raw equal |

Every relocation is bound to its linked destination. The exception table (40 bytes at
0x2f7c14) is equal. Two builds gave the same body, and flipping the low bit of any target
byte made the comparison fail. [records.json](records.json) has the target body, digests and bindings; the
`.hex` file is the Rust body after ThinLTO and before linking.

## Observations

The [approval packet](../RE-010-node115-builder-approval-source/README.md) describes the
behaviour: the user row is created first, a zero fee removes the builder, and more than ten
approvals give 0x13c. This body agrees with it. New here:

- No direct call reaches the function. Three sites call it through slot 0x64e7e90.
- The whole map code is inlined. It agrees with the source form found in the
  [map insert packet](../RE-001-node115-alt-l1map-insert/README.md), including the single
  bounds check at `base/src/l1_map/entry.rs` 64:17.
- The searches for removal and insertion call one function, 0x4553fd0. Our build has two
  symbols for them, one for each closure type.
- When rows move to a tree, the old row buffer is dropped through jemalloc's sized free.

## Inference and limits

- `VacantEntry::insert` is inlined by ThinLTO only, with `insert_entry` already part of it.
  In the other arrangements tried, the tree result shared its stack slot differently and
  the success tag was set once instead of on each path.
- The package uses 64 codegen units, so that no units are merged. With 16 units the match
  depended on the package hash that Cargo passes to the compiler: one of three package
  versions matched. With 24, 32, 64 and 128 units all three matched.
- The inline attributes, unit count, ThinLTO, jemalloc and the second map users `entry_of`,
  `remove_user` and `set` are reproduction conditions. They do not describe the original
  source or build.
- The file and line of our own bounds check differ from the target's. Its record is a
  relocation here, and only the linked record is checked.
- `Failure` lists the tag seen here. `First` and `Last` only fix the tag range, size and
  alignment, so that success is 0x1a2.
- Callees are relocations, and our copies are not claimed to match them. Names are
  inferred. No component gate changes.

## Reproduce

Cargo needs the locked packages in its cache. The rebuilt program is not run.

```
python3 research/work-items/RE-004-node115-approve-builder-fee/verify.py
cargo +1.95.0 test --locked --manifest-path research/work-items/RE-004-node115-approve-builder-fee/Cargo.toml
python3 -m unittest tests.test_approve_builder_fee_115
```
