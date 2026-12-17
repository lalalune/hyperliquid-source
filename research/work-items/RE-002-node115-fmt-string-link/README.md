# RE-002 · Writer pairs and the short RawVec reserve body

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Offline static comparison. Baseline registry `ad44ac2fb4e44a55188ce134e288f31c3870ca89`.

| Scope | Complete FDEs | Original equal | Direct equal | Shift mismatches |
| --- | ---: | ---: | ---: | ---: |
| Wave 14 writer aliases | 41 | 4,124 | 4,428 | 86 |
| Wave 18 reserve specialization | 2 | 230 | 254 | 6 |

All 43 functions match unmasked. This gains 328 raw bytes against the registry. The [earlier sequence packet](../RE-002-node115-serde-json-seq-link/README.md) already had 4,286 direct bytes and 4,423 trial-inclusive bytes across these 41 writers. Accounting for that overlap, the two groups together gain 166 beyond earlier direct fields or 29 beyond trial-inclusive results. All 88 fields are direct here. Adding eight bytes to every destination breaks all 43 bodies with 92 byte differences. The negative archive uses the same offsets as the positive one.

## Source, aliases and controls

* Verify complete compiler sections, FDEs and typed relocations against the [wave 14](../RE-002-node115-ser-encode-wave14-census/README.md) and [wave 18](../RE-002-node115-revm-alloy-wave18-census/README.md) censuses. The [sv1 build](../RE-002-node115-thinlto-std-vendor-census/sv1/Cargo.toml) emits standard library methods in a clap object. One member contains both `String`'s `fmt::Write::{write_char,write_str}` and `Vec<u8>`'s `io::Write::{write,write_all}`. Both second methods have identical 108-byte sections and relocation geometry, also shared by the earlier JSON emitter reference. The registry tags preserve earlier attribution. No specific serializer, original Rust type or dependency identity follows from these equivalent implementations.
* Match the [wave 6 build](../RE-002-node115-rust-vendor-wave6-census/w6_chrono_ruint_keccak_itoa/Cargo.toml)'s 127-byte `do_reserve_and_handle` at 0x1437340 and 0x474e640. Both require the 206-byte `finish_grow` specialization. Require the same source member, established order, immediate FDE predecessor, 16-byte alignment and already exact predecessor code. Among four complete compatible helpers this yields 0x1437270 and 0x474e570 respectively. Independently match the unique `handle_error` section and its unique GOT pointer for the four remaining fields.
* Find all compatible first methods outside the measured set. Each source pair occupies successive text sections separated by a relocation section. Require both methods to reference the identical reserve symbol. In the binary require consecutive aligned FDEs, no intervening FDE and complete equality of every first-method byte, including all its resolved fields. Use the external first-method call to choose a source-compatible reserve body, requiring either an already exact registered helper or one of the two short specializations independently reconstructed above. Use the named memcpy import. No proximity search, measured caller operand or previous trial prediction supplies any destination.
* Forty of the 41 remaining writers pair with 270-byte `write_char` methods. Only 0x162c820 pairs with a 102-byte vector `write` method, at 0x162c7b0. Exclude the two [URL](../RE-002-node115-url-text-link/README.md) and two [JSON](../RE-002-node115-serde-json-reserve-link/README.md) records already covered. No anchor receives new credit.
* Freeze all signed little-endian `S+A-P` assignments before comparing measured fields. The prior wrong predictions at 0x473c770 and 0x474c040 are retained and retested. Both use the 127-byte body at 0x474e640. Additional work is needed for other monomorphizations, runtime behavior, crate versions and whole-ELF equivalence.

## Replay

Rust 1.95.0, Python 3.14, pyelftools 0.33 and Capstone 5.0.7. Run from the repository root. Repeat in another empty build root. Only the compiled objects are used. Neither built executable nor captured node is run.

```sh
set -e
packet=research/work-items/RE-002-node115-fmt-string-link
sv=research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1
w6=research/work-items/RE-002-node115-rust-vendor-wave6-census/w6_chrono_ruint_keccak_itoa
(cd "$packet" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d)
target=x86_64-unknown-linux-gnu
git show ad44ac2fb4e44a55188ce134e288f31c3870ca89:research/byte-windows.json > "$tmp/registry.json"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build -j1 --offline --locked --release \
  --manifest-path "$sv/Cargo.toml" --target "$target" --target-dir "$tmp/sv"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build -j1 --offline --locked --release \
  --manifest-path "$w6/Cargo.toml" --target "$target" --target-dir "$tmp/w6"
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp/sv/$target/release/deps" "$tmp/w6/$target/release/deps"
```
