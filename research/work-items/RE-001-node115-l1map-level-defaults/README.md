# RE-001 #3906 · L1Map level defaults and lazy insertion

Component `foundation`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `8bfb832d39260c14121e8cb9d18e0cb0d185b0b3`.
Can the integrated [map](../../../src/node115-base/src/l1_map.rs) reproduce
the three open entry bodies including their value construction? All addresses
are ELF VAs. Bounds are half-open .text ranges from .eh_frame.

| Target | Method | Raw equal | Equal outside fields | Caller E8 sites | Tree / deque calls |
| --- | --- | ---: | ---: | --- | --- |
| 0x3f15740..0x3f1595f | or_insert_with | 525/543 | 523/523 | 0x447563f, 0x4475918 | 0x370cfd0 / 0x454c5e0 |
| 0x4da5f90..0x4da61e7 | or_default | 581/599 | 579/579 | 0x591190b | 0x51ec330 / 0x57eaa70 |
| 0x4da7010..0x4da7267 | or_default | 581/599 | 579/579 | 0x5911bab | 0x51f1b30 / 0x57ec5f0 |

## Observations

* At 0x3f15756 the tag-one arm skips the closure. On a miss, 0x3f15770
  reads the counter at +64 through the first capture. INC, CMOVNE against
  all ones and the store at 0x3f15785 saturate at u64::MAX. The previous
  value goes to +40 of the new 104-byte row. Two 20-byte copies go to
  +64 and +84, and 16 bytes go to +0. The words at +16..+40 become
  (0,8,0). The ring stride is 128 and the value displacement is 24.
  Both calls are in 0x4473d10. See also the [bounds edge](../RE-001-node115-loc-edge-3f1594d/).
* Both [ring append callers](../RE-006-node115-book-ring-append/)
  pass a stack entry into the 599-byte bodies. Tree access scales by
  128, ring access by 136 with a value displacement of 8. At method
  +0x42..+0x93 the initializers write zero tags at value +0,+16,+32,
  two empty collections at +48 and +80 and two zero words at +112.
  The vacant ring path loads its index at entry +32 and key at +24.
* Each method has two PLT32 calls, two PC32 loads of panic data and
  one GOTPCREL call via 0x64df770 (RELATIVE to 0x1680bd0). The bounds
  message is `Out of bounds access` and the target Location names
  `base/src/l1_map/entry.rs` at 64:17. The local map uses a different
  source path and position. [Records](census.json) give the exact
  offsets, addends, target destinations, FDE coordinates and hashes.
  [Replay](census.py) decodes callers from their enclosing FDE starts,
  checks the full CIE and compares FDE bytes apart from the CIE distance
  and initial PC (bytes 4..12). None has an LSDA.

## Implementation and controls

[MIT roots](roots.rs) use the existing map unchanged. Taking method
addresses preserves the standalone FUNC symbols. The layout witnesses
are inferences. A nonzero signed key places the vacant key before the
index. Declaring the third option after both collections and keeping
the last two words separate reproduced the level store order. The
[prior level probe](../RE-006-node115-level-map-l1map/) got 524 and
568 bytes. Here an array for the last two words still yielded 599 bytes
but only 516 raw equal. A 16-byte array of two u64s in Data gave a
541-byte lazy method. A tuple gave 543 bytes and the target copy order.

Two identical rustc 1.95.0 object builds give 1,142 unique compiler
bytes in [bodies.bin](bodies.bin). Both level targets use the same
source offset with distinct call bindings. The three disjoint target
ranges total 1,741 bytes, 1,687 raw equal and 1,681/1,681 equal outside
15 four-byte relocation fields. Zero whole bodies are raw equal.
Each field is checked against a pinned target destination. No placement
credit. All 1,741 one-bit changes (one per byte including displacements)
and one-byte truncations and extensions fail comparison. Six Rust tests
exercise offsets, saturation, occupied reuse, both stores and invalid
index handling on reconstruction only. See [offline output](offline.log).

## Reproduce

Run at repository root with Linux x86-64, Python 3.12, pyelftools 0.33,
Capstone 5.0.7 and rustc 1.95.0. Only the Rust sysroot is required.

```sh
p=research/work-items/RE-001-node115-l1map-level-defaults
python3 "$p/census.py"
rustc +1.95.0 --edition=2024 --target=x86_64-unknown-linux-gnu --test -O -Coverflow-checks=on "$p/roots.rs" -o work/level-defaults/tests
work/level-defaults/tests --test-threads=1
python3 "$p/register.py"
python3 tools/byte_window_overlaps.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use `census.py --write` to refresh the two comparison artifacts and
`register.py --write` to run tools/register_census_delta.py and move
only these three rows into fp-foundation. Regenerate with `make catalogue`.

## Remaining gaps

The precise source types, validity of zero keys and meaning of captures
remain open. The direct helper lengths here are 5,589/352 vs 455/354
for the lazy method and 5,917/306 vs 499/286 for the level methods.
No helper, caller, panic data placement, vtable or whole-ELF credit.
No component gate change. Next check the 455-byte tree insertion
callee against the 20-byte key and 104-byte value layout.
