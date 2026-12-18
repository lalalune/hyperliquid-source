# RE-006 #3915 · Which tree step serves the best price of both sides?

Orderbook, Linux x86-64 node #115, ELF VAs, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 9f757598e451611aa7126ef988a698cb2985461c. Static comparison only.

## Result

The [original best-price build](../RE-006-node115-orderbook-best-prices/)
reproduced 7,421 of 7,500 bytes before placement. Its stand-in left all
24 calls without a matching callee in that build. Here each reader calls
the same build's actual B-tree iterator twice. Both object bodies match
the original unplaced bytes. After placement all 12 complete FDE bodies
match, 7,500/7,500 bytes with no masks. No new reader IDs. The three
548-byte iterator FDEs match too, already counted in rust-alloc.

| Stepping in place (650 B each) | Through first (600 B each) | Iter::next | navigate.rs Locations in call order |
|---|---|---|---|
| 0x22f6370, 0x22f6860 | 0x22f6600, 0x22f6af0 | 0x2389af0 | 0x642fbc0, 0x642e318 |
| 0x46df820, 0x46dfb90 | 0x46df360, 0x46df5c0 | 0x37c5dd0 | 0x646ebd8, 0x646aa60 |
| 0x50eaf10, 0x50eb1a0 | 0x50eb430, 0x50eb690 | 0x5138500 | 0x64a3718, 0x64a2068 |

[Raw output](offline.log) includes 11 incoming direct calls decoded from
the enclosing FDEs, including 0x23f0a80+0x529 and 0x38e0100+0x32d.
No incoming edge established here for 0x50eb690. Each row above uses
one iterator for both sides and both reader forms. This supports the
inference that each 32-byte side uses the same signed key and 128-byte
level layout. The ring stride is 136. The two result words encode the
unsigned magnitude of each first key, with zero for absence or a zero
key. Neither market identity nor the original Rust type names follow.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33, Capstone 5.0.7 and rustc 1.95.0 (LLVM 22.1.2).

```sh
p=research/work-items/RE-006-best-price-22f6370
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/prices.py" > work/best-prices-check.log
cmp "$p/offline.log" work/best-prices-check.log
python3 -B -m unittest tests.test_orderbook_best_prices_115 tests.test_byte_window_overlaps
```

The script copies the MIT harness and its registry-free Cargo.lock from
bef6b38392 into temporary work directories. In lib.rs it removes the
stand-in and replaces tree_next(it) with it.next(). The caller source
is unchanged. It runs `cargo +1.95.0 build --release -j3 --locked --offline`
with an empty Cargo home, RUSTFLAGS=-Csave-temps and
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=5, ThinLTO, opt-level 3 and overflow
checks. It compares the extracted objects from two fresh builds. The
eight-unit control gives 764-byte readers and 516-byte steps. Neither
setting is asserted to be the original build configuration.
For regeneration use `python3 -B "$p/prices.py" --generate > "$p/offline.log"`,
then `python3 -B "$p/prices.py" --register` and `make catalogue`.
Registration uses byte_windows_io to retain each prior candidate in
fp-orderbook. The ELF, FDE and relocation readers reuse MIT code from
RE-006-i3915-twap-link and RE-006-level-option-2ddd410.

## Placement and controls

The log records half-open extents, SHA-256 pairs, decimal mismatch offsets,
object symbols and every RELA. Each signed field is S+A-P with A=-4.
Reader PLT32 fields are at +0x16a/+0x25c or +0x114/+0x226. Placement
uses the regional assignment observed in the previous packet. The other
two assignments fail for every reader. The helper PC32 targets were
identified from #115 and checked against the object's full 24-byte
Locations and the relocated file name at 0x43a956 (534:47 and 161:36).
GOTPCREL uses 0x64df830, whose R_X86_64_RELATIVE resolves to 0x1680c10
(unwrap_failed assignment from the level-option packet). Placement is
conditional on these target addresses. No target displacement bytes are
used as candidate bytes.

Both iterator specializations have identical unplaced code. Only the one
with a 40-byte FDE matches the full unwind record. The other has four
extra bytes. The two selected reader symbols both call the former.
All 12 reader FDEs (68 bytes each) and their zR CIE match after placement.
The three step FDEs, zPLR CIE and 16-byte LSDAs match with the personality
slot 0x64efa28 resolving to 0x5cad7b0. Controls reject one-byte shifts of
every destination, missing fields, truncated and flipped code, changed
frame fields, LSDA bytes and Location lines.

The panic and personality bodies, full linker layout, complete set of
incoming calls and whole-component denominator remain open. No vtable
placement is needed by these direct reader calls. No gate change.
Next check the same iterator assignment in the opposite-side reader at
0x22eea60 including its slab, allocation and unwrap paths.
