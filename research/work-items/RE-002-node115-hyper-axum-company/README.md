# RE-002 · two hashbrown bodies that an axum route map instantiates: 0x296d920 Extend, 0x4ef9650 reserve_rehash

- Component foundation, dependency group vendored-crates. Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Claim status: the byte comparison is an observation. Which first-party crate instantiates each function is unknown.
- Static analysis only. The captured binary is never executed, and the harness programs are compiled but not run.

## Result

Every body below is a complete FDE and is equal to the compiler output outside the compiler's own relocation fields.
Every relocation field is resolved in the target. Two data fields of 0x4ef9650 (+0x500, +0x507) point into another object
of the same build, which census.py marks `external symbol` and does not compare. They were compared separately: the text
`Hash table capacity overflow` and the Location `/rust/deps/hashbrown-0.16.1/src/raw/mod.rs`:37:40 are equal on both sides.

<!-- table -->

2 functions, 2306 bytes.

| Function | Bytes | Raw equal | Fields | Seed | Source symbol |
|---|---:|---:|---:|---:|---|
| `0x296d920..0x296dd02` | 994 | 936 | 16 | 1015 | `<hashbrown::map::HashMap<K, V, S, A> as core::iter::traits::collect::Extend<(K, V)>>::exte` |
| `0x4ef9650..0x4ef9b70` | 1312 | 1272 | 10 | 1018 | `hashbrown::raw::RawTable<T, A>::reserve_rehash` |

<!-- table -->

## Implementation and comparison

- Sources are public: hyper 0.14.16 with the [recovered fork patch](../RE-002-i3929-p01-hyper-fork-client/harness/hyper-fork.patch),
  hyper-tls 0.5.0, hyper 0.14.29, h2 0.3.26, http 0.2.12, httparse 1.9.4, axum 0.6.20, tokio 1.53.1, slab 0.4.9,
  native-tls 0.2.14, openssl 0.10.73. [Cargo.lock](harness/Cargo.lock) holds the exact set. The versions follow
  `RE-002-node115-data-objects/versions.tsv`.
- [setup.sh](harness/setup.sh) also removes three source lines of the fork's `common/buf.rs` without effect on release code. That
  concerns panic Locations of other hyper functions, not the two bodies here.
- These functions are generic, so they are compiled in the crate that uses them. How rustc splits that crate into codegen
  units decides what gets inlined. [gen.py](harness/gen.py) writes a small client and server program from a seed: which
  of five entry points exist, how many codegen units, and unrelated filler modules. No part of it is derived from target
  instructions. The seeds in [packet.json](packet.json) were kept from a run over seeds 1000 to 1045:
  1015 gives 0x296d920 and 1018 gives 0x4ef9650.
- [build.sh](build.sh): rustc 1.95.0, edition 2021, opt-level 3, overflow checks, ThinLTO, jemalloc 0.6.0. Two builds in separate
  directories give identical bodies.
- [census.py](census.py) resolves each field from the target. Calls must land on one function start (or the import of
  the same name) per symbol, seed and address region, GOT fields on a relocated slot, and constants, vtables, panic Locations and tracing metadata
  must be equal. Path prefixes of registry crates are normalized to crate and file.
- Controls: the check fails for a target shifted by one byte either way and for a single flipped bit outside the fields.
  Seeds that give a different split give other sizes for the same source symbol and are not counted.

- The same builds reproduce many more hyper, h2, axum and tokio functions. Other packets have registered those, so they are left out here.

## Limits

- Callee names come from the source symbols. Callees with no own window get no credit here.
- Unwind tables, final placement and the private callers are outside this packet. No gate change.

## Reproduce

```sh
p=research/work-items/RE-002-node115-hyper-axum-company
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-i3929-hyper-fork-tls-tracing-log-census/harness/Cargo.toml
bash $p/harness/setup.sh work/hyper-axum/fetch && (cd work/hyper-axum/fetch && touch src/lib.rs && cargo +1.95.0 fetch --locked)
make fde-index
bash $p/build.sh work/hyper-axum              # all seeds, twice; add seeds as arguments for a part
python3 -B $p/census.py --write work/hyper-axum   # objects to census.json and bodies.bin, then recheck
python3 -B $p/census.py                           # recheck only
```
