# RE-002 · BTree removal layouts and a two-buffer cleanup

For #3906, which of the [106 outstanding leaf witnesses](../RE-002-node115-btree-removal-layouts/comparison.json)
can an expanded set of key and value layouts explain? Can an independent
caller identify the unresolved destructor at `0x35a84eb`?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference registry at `660188b43`. The 178 intersecting prior records
are unchanged at `da9ff277b`. All measured bodies are Rust dependencies.

## Results

Of the 106 earlier misses, 23 have a candidate outside relocation fields.
The [report](linked-comparison.json) retains all 83 remaining addresses.
An earlier witness can already have a registry entry through a different
comparison. The table counts only the 84 bodies measured here, including
the balancing and destructor helpers.

| Registry outcome | FDEs | Bytes | Equal after placement | Mask bytes |
| --- | ---: | ---: | ---: | ---: |
| New, exact | 67 | 69,410 | 69,410 | 0 |
| New, partial | 1 | 2,232 | 2,224 | 8 |
| Prior, now exact | 11 | 11,916 | 11,916 | 0 |
| Prior, fewer masks | 2 | 3,371 | 3,331 | 40 |
| Prior, unchanged partial | 3 | 5,944 | 5,896 | 48 |
| Total | 84 | 92,873 | 92,777 | 96 |

The 78 exact functions cover 81,326 bytes. The 68 additions extend
coverage by 71,642 bytes. Including 707 newly equal bytes in the 13
upgrades, the registry gains 72,341 raw equal bytes. The three unchanged
partial matches remain with their earlier evidence. No first-party byte
or milestone gate changes.

## Disjoint evidence and placement

1. Start with the earlier leaf length loads and key-array displacements.
   In the 11-slot layouts tested here the length field often lies at
   `10 + 11 * (key_size + value_size)`. Use array offsets, index scales
   and copy lengths to propose splits. Test alignment variants and plain,
   single-buffer and two-buffer values. These are candidate layouts.
   Several source types can produce the same body.
2. The [probe](probe.rs) takes the addresses of 320 Rust
   `BTreeMap::remove_entry` specializations. Rust 1.95.0, LLVM 22.1.2,
   ThinLTO, PIC and the locked jemallocator supply 299 leaf definitions,
   149 of each balancing method and 15 selected drop definitions.
   Require identical bytes and fields for repeated compiler symbols.
   Compare full sections against same-length .text FDEs within 2 MiB of
   `0x1c64f90`, `0x34b0ed0` or `0x4c37f80`, masking only four-byte
   compiler relocation fields for discovery. Check the CIE, CFI program,
   extent, personality and exception tables where present. The measured
   bodies include three LSDAs spanning 108 bytes.
3. Of 246 candidates, exclude the 162 exact [prior bodies](previous.txt).
   The columns give start, registry ID, placement state and the source and
   target SHA-256 values. Recheck all excluded bodies and use the
   [earlier binding checks](../RE-002-node115-btree-removal-layouts/rebuild.py)
   for 57 data records and five GOT operands. The independent drop at
   `0x18929e0` supplies the two unwind references. Require all 199 balancing
   helpers and 15 destructors to match fully before using their addresses.
4. For each alias require compatible fields, data and call destinations.
   The [linked archive](linked-code.bin) starts from [compiler output](unlinked.bin).
   For 414 PC32, 57 PLT32 and 638 GOTPCREL operands write the independent
   destination minus the field address minus four. A changed destination
   (+8) must fail at each field. Also reject a flipped opcode and a shifted
   entry for each body. Six leaves have 24 ambiguous PLT32 calls. Leave
   those fields at compiler zero. All 36 assignments are reported and the
   [six matching trials](finite-code.bin) are excluded from exact credit.
   Selecting by the tested operand would make the comparison circular.

## The destructor at 0x34ae4d0

Both source aliases for `0x35a7830` reference the drop of `Pair<5>`.
Three complete local 48-byte destructor matches pass the raw comparison.
Use the separate 5,088-byte FDE at `0x3517560`, outside all 246 candidates.
Both this caller and the unlinked leaf have a word length load at
`+0x4ae`, key array at `+0x3d0` and multiplication by `0x58`. These
correspond to a 20-byte key and an 88-byte value. All seven direct calls
to that candidate set in the separate FDE select `0x34ae4d0`. Applying
this binding changes only the previously unresolved operand at offset
3,260 of the 3,272-byte leaf. Substituting `0x34a3b20` or `0x34ad8a0`
leaves three or two differing bytes respectively. This establishes a
layout-compatible binding within the search, without recovering the
original nominal type or the whole link.

## Replay and retained failures

The original Wave 20 verifier failed with `registered Wave-20 windows
differ from the merge plan`. It could not replay the upgrades at
`0x1cbebd0`, `0x4c91c20` and `0x4c922f0` because its placement list
lacked this packet. The additional entry selects only those three
sysroot records, checks 2,469 bytes and preserves the earlier candidates.
The initial masked report also failed the registry's ownership check.
The final records include end, source offset and source digest. All
three code archives were identical before and after that correction.

Use a fresh build directory from the repository root. This rebuilds the
probe and inspects the saved objects without executing the probe or node.
The inherited replay permits consistent compiler symbol renaming and
source CIE backpointer changes with the resolved CIE checked separately.

```sh
p=research/work-items/RE-002-node115-btree-strides
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" work/leaf-extra/final-rebuild
python3 -B -m pytest -q tests/test_first_party_byte_census_115.py -k btree_strides
python3 -B research/work-items/RE-001-node115-wave20-consolidation/consolidate.py --verify
```

See the [offline replay log](replay.txt). Reuse follows the parent
packet's locked allocator inputs and Rust sysroot terms. FDE placement
does not establish ownership of every user, ELF identity or source closure.
