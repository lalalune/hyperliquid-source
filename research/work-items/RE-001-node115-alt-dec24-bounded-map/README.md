# RE-001 node #115: insertion into the bounded L1 map (foundation-alt, Dec 24)

Component `foundation`. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses.
Static analysis and compilation only; nothing from the node is executed. No progress gate changes.

Question: which source gives the three FIFO insertions that
[RE-010-node115-rpc-store-fifo](../RE-010-node115-rpc-store-fifo/README.md) described by behaviour?

## Result

One generic method, [BoundedMap::insert](harness/probe/src/fifo.rs), compiled for three value types equals three
complete `.eh_frame` functions: 2,460 bytes. Every byte outside the recorded relocation fields is equal.

| Start | Bytes | Value | `entry` | `remove` |
|---|---:|---|---|---|
| 0x57e6750 | 602 | none (a set) | 0x4dc8e00 | 0x4ddd0b0 |
| 0x57e69b0 | 910 | one `Arc` | 0x4dccbc0 | 0x4ddd570 |
| 0x57e6d40 | 948 | 376-byte record, vector first | 0x4dcae10 | 0x4ddf0e0 |

First-party evidence: all three load the panic `Location` at 0x649cc08, which names `base/src/l1_map/entry.rs:64:17`.
`verify.py` reads that record from the target and requires a reference from each function.

## Observations

* Fields in memory order: ring of keys (+0x00), `L1Map` (+0x20), limit (+0x40).
* A known key gets the new value and keeps its place. A new key goes to the end of the ring. The size check follows in
  both cases, and removes from the front while the ring is longer than the limit.
* The eviction loop occurs twice in the two small functions and once in the large one. That needs the loop in its own
  method, called once after the `match`. With the loop written in `insert` the small functions have a single copy.
* `let Some(k) = pop_front() else { break }` gives the target's stack slots. `if let` and `unwrap` do not.
* The entry methods must not be inlined early: with `#[inline(always)]`, as in src/node115-base, the fields of the vacant
  entry are loaded before the branch. One shared bounds check gives the single panic location.
* `VecDeque::grow` and `Arc::drop_slow` are called through the GOT. This happens when a crate below already
  instantiated them, so [bridge](harness/bridge/src/lib.rs) does that.

## Limits

* Names, the key type and the value types are stand-ins. They fix size, order and drop glue only.
* 0x2cad330 (602 bytes) equals the set body too. It lies below 0x3800000, the range of another worker, and is not
  registered here.
* Direct calls must reach a #115 function start or a PLT stub. Callee identity, unwind records and LSDAs are not compared.

## Reproduce

From the repository root, rustc 1.95.0, pyelftools. `harness/Cargo.lock` has no registry entry. `--rebuild` compiles
twice, each time with a new empty `CARGO_HOME`.

```sh
p=research/work-items/RE-001-node115-alt-dec24-bounded-map
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/verify.py --self-test --rebuild
python3 -m unittest tests/test_foundation_alt_dec24_bounded_map_115.py
```

`offline.log` holds the output.
