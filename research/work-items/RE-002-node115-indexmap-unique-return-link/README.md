# RE-002 · Insertion return layouts

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Three 955-byte [Wave 20](../RE-002-node115-wave20-vendored-deps-census/) IndexMap insertions match all 2,865 bytes after placement of 51 relocations. Initial agreement was 2,667 bytes. A shift of eight changes 54 bytes and 326 alternate placements fail.

## Distinguishing callers

The same compiled body at the first two addresses has two candidate rehash helpers. The third address has three. All 42 registered insertion and removal FDEs are excluded before gathering outside evidence. The [payload replay](../RE-002-node115-indexmap-unique-payload-link/) supplies separate surrounding references for six source locations and repeated `finish_grow` calls.

The local Rust 1.95.0 [layout probes](returns.rs) compile four possible empty `(usize, Option<T>)` results with 32-byte payloads. Replay reads the compiler's store widths, offsets and values directly. Ordinary full insertions in three separate groups identify a grow and rehash slot pair for each observed layout. Unique insertion calls do not return the old value, so their outside consumers supply the independent input evidence.

| Insertion | Observation outside insertion | Empty result store in related full insertions | Grow / rehash |
| --- | --- | --- | --- |
| 0x3ec76d0 | 0x3694bb0 initializes a zero first word and writes a 0 or 1 state and three further words | 64-bit 2 at +8 | 0x64e6228 / 0x64e6230 |
| 0x3ec87b0 | 0x448c930 and 0x448d090 initialize a double and an adjacent byte at +8 | byte 3 at +16 | 0x64e62a8 / 0x64e62b0 |
| 0x4ef5100 | 0x5560d60 and 0x5561370 initialize 32 bytes and update all four 64-bit fields | 64-bit 0 at +8 | 0x64e62c8 / 0x64e62d0 |

Each selected pair has three independent return-store observations. The alternatives for the last group use a 32-bit discriminator or a high-bit sentinel. These layouts constrain placement without establishing the exact Rust payload types. None of the outside helper bodies or probes is added to the measured code. Other callers and whole dependencies remain open.

## Replay

Follow the [indexmap version replay](../RE-002-node115-indexmap-version-link/README.md#replay) through the offline Cargo build in two fresh roots. In each root run the following. The script also invokes `rustc +1.95.0 --edition=2024 -C opt-level=3 --crate-type=lib --emit=obj returns.rs` in the packet directory with a temporary object destination. No captured code executes.

```sh
packet=research/work-items/RE-002-node115-indexmap-unique-return-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$vd" "$tmp/harness" "$archives" "$tmp/build/$target/release/deps"
```
