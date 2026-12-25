# RE-001 · #3914 · Key set of a vote map

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One new FDE, `0x53485b0..0x534874a` (410 bytes), component `l1-shared`, dependency `rust-alloc`. Addresses are ELF VAs.
Static comparison only; no captured executable ran. No gate change.

## Observations

- Three functions call it: the vote counter `0x5373810` and the two quorum walkers `0x5373e40` and `0x5374b70`, all
  `l1-shared`. The [quorum packet](../RE-001-i3914-vote-quorums/) left it as an open callee.
- It copies a 72-byte iterator, collects 32-byte keys into a vector (`0x5b81970`), sorts them and builds the tree in bulk
  (`0x4d079a0`). Up to 20 keys go to the insertion sort `0x53f0100`, more to the function behind slot `0x64e4e18`. No keys give
  an empty set.
- It returns nothing in `rax`, and the insertion sort gets no constant arguments. Both mean that the callers, this function
  and the insertion sort were compiled in one codegen unit. The large sort is reached through the GOT.

## Reconstruction

`BTreeSet::<[u8; 32]>::from_iter` over the cloned keys of the vote map, from the standard library of Rust 1.95.0. The source
of the [harness](probe.rs) decides three things that the target shows, and all three were needed:

| Choice | Otherwise |
|---|---|
| the crate of the map also sorts such a vector, which makes the large sort an item of that crate | direct call, 1 byte less |
| four codegen units, filled so that callers, collector and insertion sort share one | 413 or 423 bytes |
| at least two callers of the collector in that unit | inlined into its caller |

374 of 374 bytes outside relocation fields are equal, 376 of 410 before the fields are filled.

## Reproduce

From the repository root with Python 3.12 and Rust 1.95.0 on Linux x86-64:

```sh
p=research/work-items/RE-001-i3914-hash-set-collect-53485b0
python3 -B "$p/verify.py"
cargo +1.95.0 test --release --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/hash-set-collect
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[verify.py](verify.py) makes two clean builds and requires equal output. It checks type, addend, symbol and destination of
each field and the three calling instructions. It rejects every single-byte flip and each omitted or redirected field.
[Results](offline.log).

## Limits

- Destinations are read from the target and checked, not predicted. The window is relocation qualified.
- The vector collect of this harness is not the target's `0x5b81970`, which another packet covers. Only the call to it is
  compared here.
- The vector functions in the probe only decide how rustc fills the codegen units. They are not claimed to exist in the node.
- The unwind record is compared in [the data packet](../RE-001-i3914-l1-shared-data-objects/).
- `jem` is the allocator stand-in of the quorum packet: the same symbols, answered by the C library in tests.
