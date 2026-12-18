# RE-002: twenty Vec<T> drop functions rebuilt from layout stand-ins

- Component: foundation, dependency rust-core (core drop glue). Issue: #11389 (part of #3929).
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the byte comparisons; the element types are layouts only, the concrete types are
  not established.

## Why

Twenty complete functions were registered as partial `vendored-crates` windows by the same-extent censuses
(`node115-i3929-hse-*`, `node115-i3929-hse2-*`). Their labels named the candidate symbol, for example
`drop_in_place<Vec<indexmap::Bucket<(String, ..)>>>` but the target code differs in the element
size and in the offset of the one heap buffer it frees, so it is not the drop glue of that type. Nothing in the target
ties these functions to indexmap.

## Result

Each target function is `core::ptr::drop_in_place::<Vec<T>>` where T is 8-aligned and owns exactly one heap buffer,
freed through jemalloc `sdallocx` by a GOT call: a byte buffer (`Vec<u8>` or `String`) or a `Vec<E>` / `Option<Vec<E>>`
of 24-byte elements that need no drop (the free size is `cap * 24`; for the `Option` the code skips any capacity
`<= 0`, which is the `None` niche). Ten of them own two byte buffers instead, each a `Vec<u8>` or an
`Option<Vec<u8>>` (two GOT `sdallocx` calls per element). A `repr(C)` stand-in with that
size and buffer offset ([harness/src/main.rs](harness/src/main.rs)), built with rustc 1.95.0, `opt-level = 3`,
`overflow-checks = true`, `lto = "thin"` and tikv-jemallocator 0.6.0, gives a body equal to the target outside its
two GOT relocation fields:

| Stand-in | T size | Buffer cap / ptr | Bytes | Functions |
| --- | ---: | --- | ---: | --- |
| `T136o88` | 136 | +0x58 / +0x60 | 130 | 0x22ff310, 0x242bee0, 0x2dde170 |
| `T128o80` | 128 | +0x50 / +0x58 | 120 | 0x22fa480 |
| `T40n8` (Option<Vec<24-byte E>>) | 40 | +0x8 / +0x10 | 132 | 0x22fef90, 0x242b9e0, 0x2777c60, 0x2dddcd0 |
| `T128w24o40` (Vec<24-byte E>) | 128 | +0x28 / +0x30 | 128 | 0x36cfb00, 0x38ec9a0 |
| `T48nn` (two Option<Vec<u8>>) | 48 | +0x0 / +0x8 and +0x18 / +0x20 | 144 | 0x21d82e0, 0x26ad6f0 |
| `T48vn` (Vec<u8>, Option<Vec<u8>>) | 48 | +0x0 / +0x8 and +0x18 / +0x20 | 144 | 0x2306ea0, 0x2433550, 0x277d7d0, 0x2def1c0 |
| `T72vn40` (Vec<u8>, Option<Vec<u8>>) | 72 | +0x0 / +0x8 and +0x28 / +0x30 | 144 | 0x23051e0, 0x2431a80, 0x277b800, 0x2deab40 |

20 windows, 2,734 bytes, all relocation-qualified, none raw-equal (the GOT displacements differ). They replace twenty
partial same-extent candidates in `research/byte-windows.json` (removed rows listed in [offline.log](offline.log)), so
2,734 bytes move from partial `vendored-crates` to relocation-qualified `rust-core`; no byte is counted twice. Three more
same-extent candidates of this kind (0x29f3860, 0x2ca8a80, 0x2f03c20, an 88-byte T with the buffer at +0x10) were
re-pointed by the info-api lane to its own rebuild while this packet was made and are left to it. Any
other T with the same size and buffer offset gives the same code, so the windows say nothing about which type it is.

The first version of this packet (four windows) recorded that a byte buffer does not fit the 40- and 128-byte drops
at +0x8 and +0x28; the target code there frees `cap * 24` bytes, and the 24-byte-element stand-ins above fit. The
48-byte T with a `Vec` of 16-byte elements at +0x18 fits 0x2304910 and its copies as well, but those are already
relocation-qualified on main (for example `node115-i3929-hse-2304910`, `p06-l1map-readers-3d85090`), so they are not
registered here; that comparison was run while exploring and is not in offline.log. `T48nn` and `T48vn` differ in one
instruction (`jle` for the `Option` niche test against `je` for a plain `Vec`), and a comparison run while exploring (not in
offline.log) gave each stand-in its own target functions only: they are not interchangeable.

## Reproduce

```sh
cd research/work-items/RE-002-node115-drop-glue-standins/harness
RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR=$TMP/dgs-target cargo +1.95.0 build --release --offline
cd - && python3 research/work-items/RE-002-node115-drop-glue-standins/census.py --generate $TMP/dgs-target
python3 research/work-items/RE-002-node115-drop-glue-standins/census.py
python3 -m unittest tests.test_drop_glue_standins_115
```

The default run needs only the committed census.json and bodies.bin; it checks every body against the target outside
the recorded relocation fields and rejects each body with its buffer-offset byte flipped.
