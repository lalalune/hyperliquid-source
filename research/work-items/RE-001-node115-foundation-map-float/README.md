# RE-001 Floating-point insertions in L1Map

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. This compares [the integrated map](../../../src/node115-base/src/l1_map.rs) with three insertion bodies that inline entry lookup. Retaining the entry method separately in the [earlier comparison](../RE-001-node115-foundation-map-lookup/README.md) produced a different call boundary.

## Observations

| Value in xmm0 | Call site | Insertion |
|---|---|---|
| Division at 0x296c1de | 0x296c1f2 | 0x2dbeb50 |
| Scalar load at 0x2c6a110 | 0x2c6a119 | 0x2dc13a0 |
| Scalar load at 0x55f6260 | 0x55f6269 | 0x4dcf640 |

The unsigned eight-byte key and binary64 value layout reproduces all three. The same-width integer value control does not. The [new regression](../../../src/node115-base/tests/map_search.rs) checks replacement at 64 rows, a miss that promotes, demotion below 32, unsigned extreme keys and retention of negative zero and NaN payload bits.

## Comparison

[Records](records.json) contain the linked callers, complete FDEs, compiler symbols, operand destinations and offsets in [compiler output](rebuilt.hex). The replay masks only compiler relocation fields. The constructors for both representations, both insertion paths and ring search reproduce in each instance. Two direct tree iterator targets at `0x24465c0` and `0x51db960` have 938 bytes on both sides with different control flow order. Other builds already cover these addresses in the Wave 20 sysroot census. This replay leaves them unequal. The deeper collection at `0x236bbf0` also differs (436 vs 545). No credit is taken for these three helper bodies.

Each insertion spans 1,090 bytes. Together they reproduce 3,121 of 3,270 bytes before masking. Fourteen distinct first-level helpers and fifteen second-level helpers qualify. Twelve add 8,572 alloc bytes and seventeen are rechecked. The comparison stops at the second level. Caller semantics, nominal types, further callee bindings and full component identity remain open.

## Reproduce

Use Linux x86-64, rustc 1.95.0 and Capstone 5.0.7. Independent code is MIT. Dependencies retain their own licenses. This replay only reads the captured target statically.

```sh
p=research/work-items/RE-001-node115-foundation-map-helpers
fi=research/work-items/RE-001-node115-foundation-map-float
for i in c d; do
    export CARGO_TARGET_DIR="$PWD/work/foundation-wave20-integrated/helpers-$i"
    cargo +1.95.0 rustc -j4 --bin map-probe --manifest-path "$p/Cargo.toml" \
        --release --offline --locked -- --emit=obj,link -C save-temps
    out="work/foundation-wave20-integrated/float-$i"
    bash "$fi/build.sh" "$CARGO_TARGET_DIR/release/deps" "$out"
    python3 -B "$fi/verify.py" "$out"
done
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --offline --locked --test map_search
```

[Offline validation](validation.txt) includes both builds and rejection of six changed caller sites, 17 changed opcodes and 144 operand redirects.
