# RE-001 Owned map replacement and unwind

Linux x86-64 #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The [Wave 20 study](../RE-012-node115-wave20-fp-base-node-forks-census/README.md) left the landing pad at `0x24252e0` unresolved. The production implementation under test is `OccupiedEntry::insert` in `src/node115-base/src/l1_map.rs`. The new ownership tests are in `src/node115-base/tests/map_replacement.rs`.

The tree arm computes the address of an 88-byte value at offset 360 plus 88 times the index. The ring arm checks the logical index before wrapping and addresses the same width at offset 32 in a 120-byte row. The previous value is moved to the result before the incoming value takes its place. On a bad ring index, the expect path uses the 20-byte diagnostic and `base/src/l1_map/entry.rs:64:17`. Its landing pad advances the incoming pointer by 16 and calls `0x2438380`. The tests follow the strong owners of a shared buffer through replacement on both representations and through unwind at length and usize::MAX.

A whole-value cleanup produced only 238 bytes. Compiling the retained generic method through an intermediate rlib with two codegen units reproduced the direct inner cleanup call as well as the indirect Arc slow path in one ThinLTO build. These are comparison settings. The nominal types and the original compilation graph are unknown.

| #115 start | Role | Raw equal | Extent | Status |
|---|---|---:|---:|---|
| 0x24252e0 | Occupied replacement | 220 | 242 | Foundation |
| 0x2438380 | Shared handle at +56 then vector cleanup | 176 | 210 | Rust core |
| 0x2439d30 | Vector cleanup on unwind | 170 | 194 | Rust core |
| 0x5a8e7c0 | Arc slow release | 51 | 57 | Previously registered |
| 0x2309b80 | Nested item release | — | 4242 | Excluded |

The [comparison](records.json) preserves FDE hashes, [raw compiler bytes](rebuilt.hex), symbols and relocation offsets. Only the four-byte compiler relocation fields are masked. The replay resolves all 23 references, including the unwind PLT import, relative slots, diagnostic, source location and direct cleanup calls. The reconstructed source has a different path and coordinates. Both locations are checked separately. Only the first three rows add coverage. The allocator and panic routine addresses are checked without claiming their bodies.

The two vector paths agree on 360-byte items and a payload at +16. The recursive vector in the probe supplies size, alignment and a fallible cleanup boundary. Its 194-byte destructor does not reproduce the tagged dispatch at `0x2309b80`. All four nested call operands point there. The unmatched body and data identity remain open.

## Reproduction

Use rustc 1.95.0 on Linux x86-64 and the locked [map helper](../RE-001-node115-foundation-map-helpers/Cargo.toml) dependencies. The independent Rust probe is MIT, the sysroot is MIT OR Apache-2.0 and the allocator retains its published terms. Only the reconstructed tests execute. The captured ELF is read statically.

```sh
p=research/work-items/RE-001-node115-foundation-map-helpers
ow=research/work-items/RE-001-node115-foundation-map-owned
for i in c d; do
    export CARGO_TARGET_DIR="$PWD/work/foundation-wave20-integrated/helpers-$i"
    cargo +1.95.0 rustc -j4 --bin map-probe --manifest-path "$p/Cargo.toml" \
        --release --offline --locked -- --emit=obj,link -C save-temps
    out="work/foundation-wave20-integrated/owned-$i"
    bash "$ow/build.sh" "$CARGO_TARGET_DIR/release/deps" "$out"
    python3 -B "$ow/verify.py" "$out"
done
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --locked --offline --test map_replacement
```

The [offline log](validation.txt) includes both builds and the ownership tests. Each replay rejects five context changes, four opcode corruptions and all 23 redirected operands even when a masked comparison succeeds.
