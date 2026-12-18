# RE-002: four Vec<T> drop functions rebuilt from layout stand-ins

- Component: foundation, dependency rust-core (core drop glue). Issue: #11389 (part of #3929).
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the byte comparisons; the element types are layouts only, the concrete types are
  not established.

## Why

Four complete functions were registered as partial `vendored-crates` windows by the same-extent censuses
(`node115-i3929-hse-*`, `node115-i3929-hse2-*`). Their labels named the candidate symbol, for example
`drop_in_place<Vec<indexmap::Bucket<(String, ..)>>>` but the target code differs in the element
size and in the offset of the one heap buffer it frees, so it is not the drop glue of that type. Nothing in the target
ties these functions to indexmap.

## Result

Each target function is `core::ptr::drop_in_place::<Vec<T>>` where T is 8-aligned and owns exactly one byte buffer
(`Vec<u8>` or `String`), freed through jemalloc `sdallocx` by a GOT call. A `repr(C)` stand-in with that
size and buffer offset ([harness/src/main.rs](harness/src/main.rs)), built with rustc 1.95.0, `opt-level = 3`,
`overflow-checks = true`, `lto = "thin"` and tikv-jemallocator 0.6.0, gives a body equal to the target outside its
two GOT relocation fields:

| Stand-in | T size | Buffer cap / ptr | Bytes | Functions |
| --- | ---: | --- | ---: | --- |
| `T136o88` | 136 | +0x58 / +0x60 | 130 | 0x22ff310, 0x242bee0, 0x2dde170 |
| `T128o80` | 128 | +0x50 / +0x58 | 120 | 0x22fa480 |

4 windows, 510 bytes, all relocation-qualified, none raw-equal (the GOT displacements differ). They replace four
partial same-extent candidates in `research/byte-windows.json` (removed rows listed in [offline.log](offline.log)), so
510 bytes move from partial `vendored-crates` to relocation-qualified `rust-core`; no byte is counted twice. Three more
same-extent candidates of this kind (0x29f3860, 0x2ca8a80, 0x2f03c20, an 88-byte T with the buffer at +0x10) were
re-pointed by the info-api lane to its own rebuild while this packet was made and are left to it. Any
other T with the same size and buffer offset gives the same code, so the windows say nothing about which type it is.

Negative results: the same recipe does not fit the partial drops of 40-, 48- and 128-byte elements with the buffer at
+0x8, +0x18 and +0x28 (0x22fef90, 0x2304910, 0x36cfb00 and their copies): the built bodies are 4 to 8 bytes shorter, so
the buffer there is not a byte buffer or T owns more. These comparisons were run while exploring and are not in
offline.log.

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
