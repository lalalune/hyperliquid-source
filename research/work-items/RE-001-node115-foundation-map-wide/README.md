# RE-001 Wide rows and unit keys in L1Map

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. This packet tests [the production map](../../../src/node115-base/src/l1_map.rs) against eleven entry bodies. The old uniform 64/32 thresholds predicted the wrong representation for several callers.

## Observations

| Row bytes | Entry functions | Observed behavior |
|---:|---|---|
| 40 | 0x3ccc050 | Unit key, compact thresholds |
| 64 | 0x3ccf380, 0x3cd7e80, 0x3ccdcb0, 0x3ccdac0 | Unit key, compact thresholds |
| 248 | 0x4dc29d0 | Compare tree length with 32 and ring length with 63 |
| 272 | 0x2db0e70, 0x4dca560 | Unit key, empty ring switches directly to a tree |
| 408 | 0x4dcae10 | 32-byte key, promote on any miss |
| 616 | 0x4dc50c0, 0x4dca370 | Small discriminant or eight-byte key, promote on any miss |

At `0x57e714c` the caller invokes the 248-byte case. A tree of length 31 goes back to a ring. A miss with 63 rows still returns a vacant ring entry. At 64 a miss forces conversion. The wider examples retain even an empty tree. Existing ring hits stay in place. The [tests](../../../src/node115-base/tests/map_wide_rows.rs) include a wrapped ring with rows in both segments.

The first established wide size is 272. The comparison probes provide no discriminator for 249 through 271, where the implementation keeps the earlier compact behavior. The formula using tuple size is an inference. Direct removal at wide sizes remains unverified. [Layouts](layouts.rs) model widths, niches and ownership. A tag of 134 models the value initialized at 0x2422a40. Nominal field types and enum meanings are open. Multiple shapes produce the same parent and helper code.

## Byte evidence

[Records](records.json) bind each complete FDE to a caller instruction, compiler symbol, target hash, compiler relocations and [raw compiler bytes](rebuilt.hex). The eleven first-party bodies cover 6,300 bytes with 6,090 equal before masking. The only masks are compiler relocation fields. All 59 parent operands are decoded, including allocator, unwind and memcmp bindings. Another 10,834 bytes in 29 distinct alloc functions qualify, comprising 12 collection builds, four searches and 13 drops. Search imports are checked. Further nested operands, data and linked-image equivalence remain open.

Four direct IntoIter destructors differ in extent at 0x3940590, 0x3939710, 0x393a980 and 0x393eea0. Their sizes and hashes are retained on the caller edges. They receive no credit. This limits the match for the first four unit-key parents even though their own bodies qualify. Component identity stays open.

## Reproduce

Use rustc 1.95.0 on Linux x86-64 and Capstone 5.0.7. Independent Rust is MIT. The sysroot and third-party crates retain their licenses. The target is only read statically.

```sh
p=research/work-items/RE-001-node115-foundation-map-helpers
we=research/work-items/RE-001-node115-foundation-map-wide
for i in c d; do
    export CARGO_TARGET_DIR="$PWD/work/foundation-wave20-integrated/helpers-$i"
    cargo +1.95.0 rustc -j4 --bin map-probe --manifest-path "$p/Cargo.toml" \
        --release --offline --locked -- --emit=obj,link -C save-temps
    out="work/foundation-wave20-integrated/wide-final-$i"
    bash "$we/build.sh" "$CARGO_TARGET_DIR/release/deps" "$out"
    python3 -B "$we/verify.py" "$out"
done
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --offline --locked --test map_wide_rows
```

[Offline checks](validation.txt) include two builds, 13 branch mutations, 11 opcode changes, 59 redirected operands and the existing lookup, promotion, demotion, removal, replacement and timestamp comparisons.
