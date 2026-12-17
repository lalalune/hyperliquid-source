# RE-001 #3906 foundation — which CID value error wins?

Linux x86-64 node #115, ELF SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `b2e0fbe83da214435193396931804cbf71e77480`.
All addresses are link-time VAs. Only the reconstructed Rust and public
reference run. No captured executable runs.

## Evidence

[Prior CID work](../RE-001-node115-cid-address-reader/README.md) established
successful values and the inner prefix test. Its node115-base parser
classifies an invalid UTF-8 cut as bad padding and all decoder failures
as bad nibbles. The original shortstring crate accepted a callback and
tested a stand-in. The new std-only `address.rs` projects five failure
classes and preserves the scalar and byte offset for bad characters.
Pass `parse_cid_address` to `build_rows`. The existing fold, SipHasher13,
letter generation and single-threaded cache in lib.rs are unchanged.
An initial lib.rs export and README edit failed make verify because the
prior shortstring-intern-cid-key packet pins both files. Both were restored.
The new sibling module imports ROW_VALUE_LEN from the crate and the Cargo
integration test includes it by path. It is not re-exported from the library.
No manifest, lockfile or production dependency changes.

**Observed.** [Raw instructions and data](offline.log) cover selected
edges. The verifier reads CIE encodings and FDE fields directly, decodes
all 769 parser and 953 iterator bytes and checks direct jumps land on
instruction boundaries. It checks the 439-byte row FDE and focused xrefs.
The row calls the key through 0x64dff40 before calling the parser through
0x64e0b88, then tests result tag 1 at 0x155cdc8.

* After stripping one lowercase prefix, fewer than 40 bytes branch to
  0x150d85c. At nonzero excess, signed byte <= 0xbf at the cut branches
  to 0x150d846 before the excess loop checks for U+0030. A nonzero
  character in that loop reaches 0x150d895. Each path references a
  different message. For valid UTF-8 the signed test selects 0x80..0xbf.
* At 0x150d73c the final 40 bytes can lose another lowercase prefix.
  The iterator then starts two bytes later with a fresh counter. The
  0x100002600 bitset selects bytes 9, 10, 13 and 32. At 0x5c4de10
  the iterator calls next_code_point and stores tag 0, scalar at +4 and
  byte index at +8. Odd digit count yields tag 1, a byte tag 2 and
  exhaustion tag 3.
* At 0x150d7bf early tag 3 goes to 0x150d83c which sets tag 1.
  Tags 0 and 1 instead go through 0x150d8e7. The loads starting at
  0x150d7c1 and split stores through 0x150d917 preserve the payload
  through the call to 0x14ccab0. After 20 bytes the extra poll must
  return tag 3. Failure writes outer tag 1.

**Inference.** Whitespace or an inner prefix makes success impossible,
yet a later invalid scalar still wins over short decode. Its offset counts
skipped whitespace and excludes both prefixes and padding. The Rust loop
can defer length failure until the end because at most 40 bytes remain.
The row test checks that a long failing name remains interned and the next
name is untouched. Local errors stand in for native allocation and unwrap.

## Reproduce

Run at repository root with Python, Capstone and pyelftools versions in
offline.log. Supply the pinned public MIT/Apache-2.0 archive or fetch it
once as below. The verifier checks its SHA-256 before reading lib.rs.
Build files go under ignored work/.

```sh
set -eo pipefail
p=research/work-items/RE-001-node115-part-foundation-46-proof
s=src/node115-shortstring-intern
mkdir -p work/46
curl -fsSL https://static.crates.io/crates/rustc-hex/rustc-hex-2.1.0.crate -o work/46/rustc-hex.crate
make doctor
make verify
cargo +1.95.0 test -j2 --offline --locked --manifest-path "$s/Cargo.toml" --target-dir work/46/target -- --test-threads=1
python3 "$p/verify.py" work/46/rustc-hex.crate | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Cargo output](tests.log) retains test names and summaries. The separate
tests/offline/differential.rs uses the published iterator with a driver
derived from the branches above. All 80,549 comparisons agreed including
4,110 successes. The existing base projection agreed on success and bytes
throughout. Removing the inner strip caused 4,972 disagreements. Inverting
the signed branch in a private byte buffer also failed the predicate check.

## Limits

The [prior dependency build](../RE-002-node115-primitive-types-link/README.md)
matches 953/953 iterator bytes without masks, rechecked here. The standalone
rustc 1.95.0 build emits 942 bytes and supplies only the behavioral reference.
A separate exploratory DefaultHasher range/map/for_each String push probe
with opt-level 3 and overflow checks emitted 633 bytes against 574 at
0x155ced0. Neither mismatch earns identity credit. No new registerable
window, parser compiler identity, whole-ELF comparison or gate is claimed.
The differential tests a static interpretation of control flow. Native
error layout, formatting, unwinding and concurrency remain open. Next trace
the conversion at 0x14ccab0 to determine which payload fields survive boxing.
