# RE-002 · Arc-backed hashbrown tables

Static comparison of four existing [Wave 4](../RE-002-node115-thinlto-wave4-census/) FDEs against Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The source comes from independently compiling the [revm 41 harness with ruint 1.20](../RE-002-node115-ruint-text-link/). The published crates retain their original licenses. The exact node lockfile remains unknown.

## Results and controls

| Family | FDEs | Before linking | Complete matching bytes |
| --- | ---: | ---: | ---: |
| reserve_rehash | 2 | 3,562 | 3,696 |
| RawTable drop | 2 | 512 | 526 |

The [comparison](linked-comparison.json) records 4,222 matching bytes across the four bodies, an improvement of 148 bytes with 40 directly predicted fields. All 92 alternate placements fail. Advancing every destination by eight changes 41 bytes. There are no trial placements, masks or remaining differences in these caller sections.

* Two 1,848-byte reserve functions at 0x1434c70 and 0x14476c0 follow a matching sequence of three separate cleanups. Source section order and alignment predict the 21-, 182- and 81-byte addresses in both sequences. There are nine fixed-body aliases of the 106-byte hash_one. Only five reference both the verified global seed and a compatible Nibbles hash calling the same foldhash long-input helper. Choose the nearest qualifying copy in each group. Literal and panic placement uses the [Alloy replay](../RE-002-node115-hashbrown-alloy-link/) with all Wave 4 hashbrown bodies excluded from panic discovery.
* The 263-byte drop functions at 0x29e86a0 and 0x5be43f0 use the same named Arc::drop_slow symbol as a separate 21-byte FnOnce wrapper from revm_database. Three matching wrappers at 0x2c87a00, 0x3cf0cc0 and 0x5be4280 independently reference slot 0x64e4fa8. This fixes the caller displacement before either measured field is compared. The slot resolves to 0x5bde820. Its 273-byte destination differs from the rebuilt 256-byte specialization. Both hashes and lengths are retained as negative evidence. No credit for the destination, outside witnesses or first-party code.

## Offline replay

Follow the [ruint text replay](../RE-002-node115-ruint-text-link/README.md#offline-replay) through the patched W3 build with Rust 1.95.0. Continue in the same shell from the repository root with Python 3.11+, pyelftools 0.33 and Capstone 5.0.7. Neither executable was run. The two independent builds produced identical bytes and reports.

```sh
p=research/work-items/RE-002-node115-hashbrown-arc-link
git show ad44ac2fb4e44a55188ce134e288f31c3870ca89:research/byte-windows.json > "$tmp/baseline.json"
python3 -B "$p/rebuild.py" "$tmp/baseline.json" "$tmp/w3_revm41/Cargo.lock" "$tmp/w3/$target/release/deps"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
