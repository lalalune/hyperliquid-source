# RE-001 #3906: MessagePack readers of insertion-ordered maps, node 115

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `foundation`. Question: which source and which build conditions give the
`visit_seq` bodies that fill an `IndexMap` and reject a repeated key?

## Result (partial; no gate changes)

| Component | Dependency | Windows | Bytes | Raw-equal bytes |
| --- | --- | ---: | ---: | ---: |
| foundation | first-party | 45 | 55,913 | 50,311 |
| foundation | rust-core | 15 | 8,235 | 7,001 |
| foundation | vendored-crates | 1 | 1,051 | 980 |
| **Total** | | **61** | **65,199** | **58,292** |

These builds reproduce 47 further bodies that are already registered and are not credited
here: 31 SeqMap visitors in `foundation-seqmap-bin-visitors.json` (registered in parallel
by another worker), four core drops in `exact-copies.json` and twelve in
`rust-core-state-type-drop-glue.json`. Six other matches failed the operand or attribution check.

Every window is a complete `.eh_frame` range, equal to a compiled function outside
its recorded relocation fields.

## Observations

* The bodies contain `duplicate key` as two overlapping eight-byte immediates, take a
  `RandomState` from thread-local storage, and insert into an `IndexMap`.
* Where the target frees the hash table it first tests the computed size for zero. The
  type library of `RE-008-alt-spot-evm-outcome` did not do this; with the `allocator-api2`
  feature of hashbrown 0.15.2 it does.
* Most targets call the key hash out of line and contain `IndexMap::insert_full` inline.
  A build in which insertion is the only user of the hash folds the hash into
  `insert_full` and calls that instead. With three more users of the same map
  (`get_index_of`, `get_mut`, `swap_remove`; feature `lookups`) the bodies agree.
  Some targets match only the build without these users.
* Six bodies contain the wrapper drop of the replaced value inline and
  call the drop of the value itself. That needs a second user of the value drop (feature
  `value-drops`). Hence three builds.
* Each such body has one or two R_X86_64_GOTTPOFF fields. The target linker rewrote them
  to local-exec form. `census.py` accepts exactly the rewrite that
  `tools/byte_progress.py` checks (`gottpoff-ie-le`). The census scripts of the earlier
  packets skip every function with this relocation, so they did not report these bodies.

## Inferences and limits

* The type library (`harness/l`) is the one of `RE-008-alt-spot-evm-outcome`; only the map
  reader gained the `lookups` users. Key and value types fix size, niche and drop glue. One
  compiled body can fit several targets whose callees differ, so a label does not prove the
  key and value type at that address.
* Operand checks: constants, jump tables and data are compared by content, direct calls
  must reach a function start, a thread-local field must hold a negative offset. Callee
  identity is not compared.
* Not compared: unwind records, LSDAs, and which thread-local variable is addressed.

## Reproduce from the repository root

```sh
p=research/work-items/RE-001-node115-foundation-p07-seqmap-rmp-readers
export CARGO_HOME=$(mktemp -d) RUSTFLAGS=-Csave-temps
cargo +1.95.0 build --release --offline --locked --manifest-path $p/harness/Cargo.toml --target-dir work/seqmap-a
cargo +1.95.0 build --release --offline --locked --features lookups --manifest-path $p/harness/Cargo.toml --target-dir work/seqmap-b
cargo +1.95.0 build --release --offline --locked --features value-drops --manifest-path $p/harness/Cargo.toml --target-dir work/seqmap-c
python3 $p/census.py --verify --rebuild work/seqmap-a/release/deps,work/seqmap-b/release/deps,work/seqmap-c/release/deps
python3 -m unittest tests/test_foundation_p07_seqmap_rmp_115.py
```

[offline.log](offline.log) holds the output of these commands.
