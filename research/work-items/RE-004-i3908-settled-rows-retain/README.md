# RE-004 #3908: totals of settled rows (0x2317810 and 0x5b2c080)

Component `assets`, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Bounded question: can the complete FDEs `0x2317810..0x2317b04` and `0x5b2c080..0x5b2c374` be rebuilt from
independent Rust? No gate changes.

## Result

Two first-party FDEs, 1,512 B, from one compiled body of 756 B. No difference outside relocation fields (664 and
681 B raw-equal). All 24 relocation fields of each copy refer to the expected destination.

## Observed

- Arguments: a vector of 72-byte rows and a map from a 20-byte key to a `u64`. The function is `Vec::retain`,
  including its cleanup when the closure panics.
- A row whose word `+0x20` is not zero stays. For any other row the word `+0x28` is added to the map's value for
  the key at `+0x30`, starting from a default value, and the row is dropped.
- On overflow the sink `0x4524e40` is called with 0 and `l1/src/qtys/mod.rs:835:1`, and the value saturates.
- After each addition the 24-byte lazy static `0x64f01c0` is built if necessary. Its value is not read. Other
  packets found the same in many functions, for example `RE-001-i3917-bridge-retain-predicates`.
- The two copies are equal except for their callees: `0x2db1410` and `0x24239e0` against `0x4dc2d80` and
  `0x4da3f20`, which find the map entry and insert a default value. The first copy is called from `0x2c71250`, whose
  packet describes it as block-end processing; the second from two unregistered functions.

## Source shape

The closure copies the three fields out of the row before it tests one. The lazy static is touched by a function in
another crate. When that access is inlined early, its acquire load makes the compiled loop load the vector's pointer
again for each row, which the node does not do.

## Inferred or unknown

Names are inferences, including "settled": what the word `+0x20` counts is not established, nor are the first four
words of a row. Why the node has two copies is unknown; two crates that use the same generic code would explain it.
The map functions, the overflow sink and jemalloc are boundaries. The map stand-ins never change between ring and
tree storage as the node's map does.

## Reproduce

From the repository root, with rustc 1.95.0 and Python 3:

```sh
bash research/work-items/RE-004-i3908-settled-rows-retain/replay.sh   # two clean builds and unit tests
python3 research/work-items/RE-004-i3908-settled-rows-retain/census.py --verify
python3 -m unittest tests.test_assets_i3908_settled_rows_retain_115
```

[offline.log](offline.log) is the replay output. The harness has no dependencies and no lockfile. The test flips
one bit outside and inside the relocation fields as negative controls. The captured node was only read, never
executed. MIT.
