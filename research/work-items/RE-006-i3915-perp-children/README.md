# RE-006 #3915 • How does the perpetual child lookup dispatch a mapped order?

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs, exclusive ends. Base 7858003872. One new complete
relocation-qualified function at 0x59448b0. No gate change.

## Observations

The builders 0x58eb9d0 and 0x58ed0f0 call 0x5b72fa0 at 0x58ebc6c
and 0x58ed440. That collector calls 0x59448b0 twice, at 0x5b72ff6
and 0x5b730a8. The lookup has three direct rendering paths.

* On a user and ID hit, 0x5944b78..0x5944b8b copies the user's
  20 bytes. 0x5944b94 compares the dword at the mapped payload with
  two. Equality advances the pointer by eight and calls 0x58ed0f0 at
  0x5944baa with book, inner payload, user copy, ID and metadata.
  Otherwise 0x5944bb1 loads the word at book +0x110 and the call at
  0x5944bc3 passes this word, the outer payload, ID and metadata to
  0x58ec4f0. Both branches use rsp+0x58 for the result.
* The index probe at 0x5944b18 leads to the fallback. 0x5944b27
  checks the index against the entry count. 0x5944b38 reads the
  slab index from offset 16 of a 24-byte entry. 0x5944b3d checks
  it against book +0x90. The slot stride is 0x110. Here a dword
  of two skips the slot. Other tags reach 0x58eb9d0 at 0x5944bee.
* Both mapped and slab paths copy 168 bytes through 0x64df508 at
  0x5944bfe. The latter builder stores an additional word at +0xa8
  at 0x58ebdde, outside this copy. Its missing-asset panic references
  [perp_meta.rs:163](../RE-001-node115-loc-edge-58ebe0e/). This
  supplies the perpetual attribution alongside the matching book layout.

## Implementation and comparison

[state.rs](state.rs) adapts the MIT [spot lookup](../RE-006-i3915-children/).
Market, trigger, trailing and the tag interpretation are inferences.
The 216-byte secondary value projects a word and 208 bytes. Only its
low dword selects the builder. A u64 comparison produced 893 bytes.
Putting the dispatch directly inside the closure reloaded metadata on
each path and produced 902. The inlined secondary function captures
metadata once. Its external calls are static archive contracts for the
three builders. Tests substitute owned rows. No captured code runs.

[perp.py](perp.py) uses the pinned spot verifier's locked builds, ELF
extraction and placement. Two independent builds per setting agree.
The [records](windows.json) preserve raw differences, offsets in
unplaced.bin and bodies.bin, relocation symbols and roles, CFI and LSDA.
GOT slots, the PLT stub, helper entries and five panic Locations are
checked against #115. These are target-informed assignments. Placement
uses S+A-P and addend -4 for each PC32, GOTPCREL and PLT32. No masks.

| Complete FDE | Raw equal | RELAs | Placed | Treatment |
| --- | ---: | ---: | ---: | --- |
| 0x59448b0..0x5944c2c | 856/892 | 10 | 892/892 | New callback |
| 0x5b72fa0..0x5b731b4 | 487/532 | 13 | 532/532 | Collector twin excluded |

The collector has exactly the spot collector's unplaced bytes. Each
substitution of 0x5944560 for the perpetual callback fails. It receives
no additional registration. The callback has an 80-byte matching FDE
and no LSDA. The collector has an 84-byte matching FDE and 56 matching
LSDA bytes. Both CIEs agree after placement. Five supporting comparisons
also place exactly, including the two deque searches, the index probe
and both drops. The probe has four extra object CFI padding bytes and
a different length word. These shared helpers receive no added credit.

The [log](offline.log) records 3,144 byte, relocation, extent and
unwind controls plus the two wrong callback tests. Tests exercise
all four map representation combinations, missing entries, precedence,
different users, duplicates, growth, slot bounds, a high word above
tag two and the market argument. No claim on arbitrary invalid tags,
helper behavior outside the tested contracts, original source types,
global linker layout, final call graph or unwinding at runtime.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7.
rustc 1.95.0, Cargo.lock, release, overflow checks, PIE, ThinLTO,
save-temps and four jobs. The verifier remaps the same two vendored
paths as the spot packet. Inline threshold 80 selects the collector,
225 the other six bodies. With 225 the collector has 725 bytes and
with 80 the callback has 345. This leaves a single matching build open.
Next compare the 0x58eb9d0 slab renderer, including its empty symbol
initialization before the missing-asset panic.

```sh
d=research/work-items/RE-006-i3915-perp-children
(cd "$d" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked -j4 --manifest-path "$d/Cargo.toml" --target-dir work/i16/tests
python3 "$d/perp.py" >work/perp-children.log
diff -u "$d/offline.log" work/perp-children.log
objdump -d -Mintel --start-address=0x59448b0 --stop-address=0x5944c2c artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5b72fa0 --stop-address=0x5b731b4 artifacts/node/115/hl-node
```
