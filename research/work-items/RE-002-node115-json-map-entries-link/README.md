# RE-002 · JSON Value map entries in two output formats

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Link two [Wave 5](../RE-002-node115-thinlto-wave5-census/)
SerializeMap::serialize_entry bodies. The locked w5_serde_http
project reproduces the original sections, symbols and field geometry.
Retain both compiler aliases for the MessagePack entry.

| FDE start | Sink | Raw | Earlier partial | Linked |
| --- | --- | ---: | ---: | ---: |
| 0x159c360 | JSON | 366 | 370 | 398 |
| 0x530d710 | MessagePack | 222 | 226 | 240 |

## Placement

Exclude both [measurements](windows.json) before recovering any
bindings. Preserve eight uncredited witnesses in the
[report](linked-comparison.json). For each of three external Value
serializers, decode the RIP-relative jump table and check that all
six distinct case addresses are instruction boundaries in that FDE.

* The JSON Value writer at `0x159ce70` calls the same escaped
  contents helper three times and a single reserve helper eighteen
  times. Rebuild the uncredited contents helper and check the
  [reserve code](../RE-002-node115-sort-reverse-link/). The peer
  at `0x159ca40` agrees on both methods. Its unreachable branch
  identifies the matching panic message, slot and ser.rs Location
  at 641:42.
* The first MessagePack Value writer at `0x531c260` calls the
  second at `0x531c750`. Their six-entry tables are adjacent.
  The compiler's first writer uses one write_str symbol twice
  followed by the buffered one. The other writer uses only the
  buffered symbol. The two external FDEs have this same call
  pattern. Compare their complete [MessagePack write_str helpers](../RE-002-node115-rmp-encode-link/).
  Both share the checked addition panic and the rmp-serde encode.rs
  Location at 525:17.
* The linked external Value methods themselves remain open. Their
  FDE lengths are 1,710, 1,257 and 1,550. The respective Wave 5
  candidates are 1,516, 1,268 and 1,709 bytes. This comparison
  establishes the addresses used by the two map entries only.

## Checks

Reconstruct all operands before checking the
[earlier partials](../RE-002-node115-thinlto-external-slots-link/).
Both panic fields at offsets 226 and 236 agree. The other bytes of
the partial images equal the compiler inputs. All **638 of 638
bytes** agree without masks. The two CIEs and unwind programs agree
separately. Neither FDE has an LSDA. Verify 10 PLT32, three PC32
and two GOTPCREL fields. Both one-byte shifts fail. Corrupting
one bit at every compiler offset fails or invalidates a relocation.
Moving each destination by eight gives 15 differences in 15 tests.
All 68 alternative bindings fail with 239 differences.

## Offline replay

Use Python 3.14, Capstone 5.0.7 and Rust 1.95.0. Follow the
[external-slot recipe](../RE-002-node115-thinlto-external-slots-link/)
for the cached crates, compatible OpenSSL headers and locked ThinLTO
objects. Pass the existing object directory or build in a fresh root.

```sh
set -e
p=research/work-items/RE-002-node115-json-map-entries-link
python3 -B "$p/rebuild.py" --objects "$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps"
CARGO_BUILD_JOBS=3 python3 -B "$p/rebuild.py" --build-dir "$(mktemp -d)"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) compares the retained surge objects and
the separate clean build. Neither probe nor node was run. Other methods,
data identity, dynamic libraries and whole-ELF identity remain open.
