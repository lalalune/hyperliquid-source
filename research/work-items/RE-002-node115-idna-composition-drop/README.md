# RE-002 #3929 · IDNA cleanup on Linux x86-64 node 115

Foundation / vendored-crates. Static comparison against SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [IDNA location analysis](../RE-002-node115-dep-vendored-crates-idna-proof/README.md)
suggests process_innermost and after_punycode_decode for the two callers.
Can ICU explain the repeated unsigned comparison with 18 and the second free?

## Layout evidence

At 0x2ea1a20 the second caller reads RSI from RSP+0x78. At 0x2ea1a28 and
0x2ea1a4a it branches below 18, skipping loads from +0x88 and +0x80
respectively. The cleanup at 0x2ea25d6 passes RSP+0x58. Relative to that
base the three offsets are +32, +48 and +40. Two more calls at 0x2ea1960
and 0x2ea1982 pass RSP+0xb8. All three continue with RDI restored from
RBX and a call to 0x63f0a50. Stack reuse is possible. These sites supply
context without establishing the exact source type.

In icu_normalizer 1.5.0 src/lib.rs, Composition owns a Decomposition
with a SmallVec of 17 CharacterAndClass entries (u32), and a Char16Trie.
The latter uses ZeroVec of u16 in icu_collections 1.5.0. With smallvec
1.13.2 union storage, a value above 17 selects heap storage. In the
complete FDE [0x2e9eab0, 0x2e9eae9), JB at +12 skips to +30 for inline
storage. Otherwise the call releases the pointer at +40 with four times
the capacity at +32. JE at +37 skips to +55 for zero capacity at +24.
The tail jump releases the pointer at +8 with twice that capacity.

The target-informed wrapper adds one inert word. Bare Composition yields
56 bytes with capacity fields at +24 and +16 and a shorter load from
offset zero. Both variants use ordinary compiler drop glue. The word,
input iterator and sized allocator shim are representatives. Original
wrapper identity, version uniqueness and whole caller equivalence remain
open. No gate or release claim.

## Replay

From the repository root with the node, FDE index, Capstone 5.0.7 and
Rust 1.95.0 including the x86_64-unknown-linux-gnu standard library, cache
the locked crates once and then run the offline verifier.

```sh
p=$u
cargo +1.95.0 fetch --locked --manifest-path "\$p/Cargo.toml"
python3 "\$p/verify.py" | cmp - "\$p/offline.log"
python3 -m unittest discover -s tests -p test_foundation_idna_composition_115.py
python3 tools/byte_window_overlaps.py
```

The verifier uses the RE-001 object reader on a fresh ThinLTO build.
Only the unplaced section is archived. Of 57 bytes, 49 match raw and
all 49 outside the two GOTPCREL fields match. Both disp32 fields (+26,
+51) resolve to 0x64df4a0 with RELATIVE addend 0x635de30. A bit flip at
each position fails either the comparator or the independent slot check.
The log lists start, length, raw matches, non-field matches, slot and
caller site count. No captured code runs.
