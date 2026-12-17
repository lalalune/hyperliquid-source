# RE-002 #3929 · impl-serde decoder and error reporting on #115

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation / vendored-crates. Analysis snapshot `5b43092ef2a0c940c8779189425159777cd00627`.
All addresses are ELF virtual addresses before PIE relocation. Static offline analysis only.

Which function reports the expected length on the invalid-length branch of
the checked hex visitors, and can these bodies distinguish published releases?

## Baseline and source experiment

[Inventory](../RE-002-node115-vendor-inventory/inventory.json) and
[build provenance](../RE-002-build-provenance/provenance-115.json) give no
version in the path. The [earlier bindings](../RE-002-node115-rust-impl-serde-hex-bindings/README.md)
cover the encoder and ExpectedLen display. The overflow census already places
the decoder at 0x2eabce0. The catalogue describes 0x26fa2a0 as a twin of
0x15121b0 with unverified destinations and all four callbacks below as
twins of a generic 20-byte field display.

The two crates.io archives have different pinned hashes but **identical complete
src/serialize.rs** (see [offline.log](offline.log)). The 0.4.0 checksum agrees
with the [prior harness lock](../RE-002-i3929-idna-icu-smallvec-impl-serde-census/harness/Cargo.lock).
The verifier compiles the shared Parity Technologies source (MIT OR Apache-2.0)
once per overflow setting. It exposes the decoder and expecting method as public,
uses a one-field Visitor in place of the serde trait context and preserves the
decoder line positions. No captured code executes. The reference file contains
object section hashes and RELA records reduced to offset, type and symbol,
literal bytes or line/column. With overflow checks disabled the decoder is 444
bytes. With checks enabled it matches 472/496 raw and all remaining bytes
are six four-byte relocation fields. The isolated build supports checked
arithmetic here. It cannot identify global flags, Cargo features, private
patches outside these paths, or a unique crate version.

## Caller and data evidence

The verifier re-reads PC-relative FDE start/range and CIE backlinks from
.eh_frame using the index, linearly decodes each examined visitor, decoder
and formatter, and checks internal jump boundaries. Scanning .text for
FF 15/25 RIP-relative references to 0x64e0bd0 yields eight calls, all in
those visitors. The RELATIVE addend is 0x2eabce0. Other call forms remain open.

| 264-byte visitor | 288-byte visitor | error table | method at +24 |
|---|---|---|---|
| 0x15121b0 | 0x15122c0 | 0x63fbda0 | 0x15009a0 |
| 0x26fa2a0 | 0x26fa180 | 0x64366f0 | 0x26a1990 |
| 0x3fbc280 | 0x3fbc160 | 0x647afe0 | 0x3f14650 |
| 0x4ef71b0 | 0x4ef72c0 | 0x649d520 | 0x4e39690 |

All four short bodies match the [wave 3](../RE-002-node115-zforks-wave3-byte-matches/records.json)
visit_str object at bodies.bin offset 6926 outside its ten recorded fields.
For example the 0x26fa2a0 copy tests word 0x7830 at +10 and branches at +15.
The taken path subtracts two from the length, sets the pointer adjustment
to two and AL to one. At +125 it advances RSI, then copies AL to R9D.
The decoder uses R9B at 0x2eabe85 to add twice that flag to the error index.
The exact-length comparison uses twice the slice length. The range case
accepts lengths above twice the minimum through twice the capacity inclusive.
The invalid-length path loads 0x64366f0 into RAX at +191 and passes it in
RDX to 0x2cf1300. The catalogue places serde_core invalid_length there and
serde_json custom at the separate 0x2e31da0 edge. The three checked multiplies
bind to serialize.rs 266:52, 266:77 and 265:45 and the same panic slot.
The longer bodies receive edge checks only. All 16 direct error targets
have checked FDE entries, with no recursive equivalence claim.

Each table starts with words 0, 24, 8 and has a RELATIVE method pointer.
Each 51-byte method matches the rebuilt expecting method at 39/51 raw bytes.
The three remaining disp32 fields select ExpectedLen display via 0x64e0920,
the full 67-byte format object at 0x43e1d1 and core fmt write via 0x64df6f0.
The object begins with 0x40 and the text “a (both 0x-prefixed or not) hex
string or byte array containing ”. The 156-byte display also matches after
six fields, including both complete format strings. This supports identifying
these four methods as impl-serde expected-length formatting. Their generic
instruction shape alone would miss the distinction.

## Limits and review candidates

Only object relocation fields are zeroed for source comparison. The log lists
the actual destinations independently. Address agreement does not establish
unique symbol names. In particular the object requests usize Display while the
catalogue labels 0x1689420 as u64 Display, and the add-overflow destination
0x1681da0 has a core numeric overflow label. Aliasing remains possible.
The compiler's local filename differs from the target. Location comparisons
use suffix and coordinates. No whole-vtable, runtime reachability or private
caller identity claim. Coordinator can refine the four callback labels
(204 existing bytes) and the 0x26fa2a0 twin's bindings. No new byte credit
or gates. A distinguishing source file or external lock is still needed
to separate the releases.

## Reproduction

From the repository root with the authenticated ELF and FDE index, the default
check uses committed reference hashes. The optional rebuild uses two pinned
public inputs. The log records the rebuild and both corrupt-copy controls.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-impl-serde-proof
make doctor
make verify
python3 "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
# Stage public archives if absent. The verifier checks both hashes before use.
for v in 0.4.0 0.5.0; do
  curl -fsSL "https://static.crates.io/crates/impl-serde/impl-serde-$v.crate" -o "work/impl-serde-$v.crate"
done
python3 "$p/verify.py" --build >work/impl.replay
diff -u "$p/offline.log" work/impl.replay
```
