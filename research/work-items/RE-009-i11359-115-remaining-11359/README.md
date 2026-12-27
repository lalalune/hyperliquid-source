# RE-009 #11359 · Positional Context use_system_nonce

ABCI checkpoint deserialization, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `3a2ab957b183a2955a8848616ff36a956d078d9c`. MIT.

The [positional fixture](../RE-017-node115-positional-context-fixture/README.md)
skips this field. The [clock pair](../RE-009-node115-positional-context-clock-pair/README.md)
establishes the preceding count convention. The catalogue already records
239/247 raw equal bytes and eight relocation bytes for
`node115-alt-decode4-3040cb0`. This packet resolves the target-side indirect
decoder and follows the omitted and present cases to the Context output.
No new compiled match, masks or gate credit.

## Observations

[offline.txt](offline.txt) records eight FDE ranges and body hashes, selected
original bytes, decoded operands and the Rust comparison. ELF VAs in .text
map to file offset VA minus 0x1000. The table, name, unwind and relocation
records use identity file offsets. Replay checks the unwind header entries
and FDE PC and length on this pinned image.

* After total minus six at 0x30d389a, five preceding descriptor calls each
  decrement a positive count. Given eleven successfully read elements,
  0x30d3b9a calls 0x3040cb0 for zero-based slot 11.
* Zero remaining returns little-endian 0x0209 without fetching a marker.
  Otherwise the count decrements. With fresh input (cursor +0x20 equals 1),
  exhaustion takes 0x3040d09 and returns tag 0. A fetched marker advances
  the cursor once. The indirect call at 0x3040d50 uses 0x64e2590 whose
  unique .rela.dyn R_X86_64_RELATIVE addend is 0x3482410.
  The signed table at 0x78cfd8 maps c1 to tag 2, c2 to (9,0) and c3 to (9,1).
* Non-9 branches at 0x30d3bab reach Context error tag 2. On tag 9 the
  second byte survives in bpl across the last call. Its exhausted path
  at 0x3044d1e returns tag 9. With no remaining elements and normal depth
  restoration, 0x30d3c68 masks bpl by one. The store at 0x30d3d26 and
  lane copy at 0x30d3d44 put it at +0x70 + (0xc8 - 0xc0) = +0x78.
  The [writer](../RE-009-i3923-abci-checkpoint-context/README.md)
  loads there at 0x421d688 and references the 16-byte name at 0x4549c0.

## Inference and limits

Omission after eleven elements projects false without consuming the next
byte. Declaring the twelfth element and truncating instead fails. The Rust
probe starts at this slot and reports the cursor immediately after it.
Projection assumes successful later completion. A5 is a local unchanged
sentinel on failure. Error labels are descriptive. Cached markers, other
marker classes, the rest of the state and real checkpoint acceptance remain
unverified. Next check the cached-marker path. No captured execution.

## Offline replay

From repository root with rustc 1.95.0 (59807616e), Python 3.12.14 and
Capstone 5.0.7. Host tested on arm64 macOS. The initial default SDK lookup
stalled and an early empty probe stream failed comparison. Selecting the
installed SDK and clang explicitly produced the six passing rows. Linux
object compilation was separate from host execution.

```sh
set -eu
d=research/work-items/RE-009-i11359-115-remaining-11359
(cd "$d" && shasum -a 256 -c MANIFEST.sha256)
t=$(mktemp -d)
rustc +1.95.0 --edition=2021 --target x86_64-unknown-linux-gnu --emit=obj "$d/field.rs" -o "$t/linux.o"
rustc +1.95.0 --edition=2021 "$d/field.rs" -o "$t/probe"
"$t/probe" | python3 -IB "$d/replay.py" > "$t/run"
cmp "$d/offline.txt" "$t/run"
```
