# RE-001 #3906 · Drop of a global vote deque row at 0x24aee20

Foundation allocation, rust-core dependency. Linux x86-64 node #115 only,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 450df4700d, including action types from f4f05072e6. MIT probe.

## Observations

Which field is destroyed during an unwind from the first drop, and what does that
tell us about the two empty maps constructed by [the entry](../RE-001-foundation-vote-entry/)?

From ELF VA 0x2421e6f the call goes to 0x24ba4d0. Its cleanup calls 0x24aee20
at 0x24ba5d7. The complete .text FDE [0x24aee20, 0x24aee62) maps to file
[0x24ade20, 0x24ade62). RDI points to the row. After the first call, both
the tail jump and the exceptional path pass row + 240 to the same function.
The LSDA at 0x2209d0 routes the first call to +0x22 and a throw during
cleanup to +0x3c. The second field destructor has two allocation size paths.
At 0x24acbdb it multiplies capacity by 32, then at 0x24acc7d and 0x24acc81
the capacity from +32 is multiplied by 4 and then 5.

| Field offset | Object relocation | Target VA |
|---|---|---|
| +0x08 | PLT32 | 0x24b47e0 first field drop |
| +0x1e and +0x30 | PLT32 | 0x24acb80 second field drop |
| +0x38 | PLT32 | 0x63f0a50 _Unwind_Resume PLT |
| +0x3e | GOTPCREL | 0x64df4c0 resolves to 0x1680cab |

## Implementation and inference

[row.rs](row.rs) exposes the three drop functions to prevent field drop inlining.
It uses the [ordering probe's VoteGlobalAction](../RE-001-node115-alt-vote-ordering/src/action.rs)
and its separate base types with the [map implementation](../RE-001-node115-alt-vote-maps/src/l1_map.rs).
A 240-byte key precedes a 64-byte pair of L1Maps. The first probe of the entry used the opposite row order as a layout
representative. Its empty initialization cannot distinguish them. The stride
evidence here supports 32 then 20, consistent with the prior [paired-map
drop](../RE-001-node115-foundation-l1pair-drop-variants/). The element
interpretations and the enum payloads are hypotheses. Neither child receives new credit.

A separate negative comparison of the key destructor gives 758 compiled bytes
against 793 at 0x24b47e0. The first 26 bytes agree, including subtraction
of 20 and comparison against 109. The 110-entry switch at 0x5ee708 reaches
30 distinct destinations against 28 in the object. Grouping indices by
destination and comparing the first member of each group gives differences
at zero-based indices 12, 14, 102 and 109. These groups describe code sharing,
not necessarily distinct source variants. No target body is cropped.

[Typed entry replay](typed_entry.py) substitutes these same types into the
entry probe and derives Default for the pair. Four codegen units produce a
different extent. Two five-unit builds reproduce the complete 415-byte
compiler body at 0x2421da0 with the same relocation roles, Location and
CFI. See [typed.log](typed.log). This cross-check adds no window.

## Reproduce

From the repository root with pyelftools and the Linux x86-64 Rust 1.95.0 sysroot,
run these commands. Only the compiled Rust layout and map tests execute.

```sh
d=research/work-items/RE-001-foundation-vote-row
python3 -B "$d/census.py"
python3 -B "$d/typed_entry.py"
rustc +1.95.0 --edition 2024 --crate-type=rlib --crate-name=base_types research/work-items/RE-001-node115-alt-vote-ordering/base-types/src/lib.rs -o work/libbase_types.rlib
rustc +1.95.0 --edition 2024 --test "$d/row.rs" --extern base_types=work/libbase_types.rlib -o work/rowtests
work/rowtests --test-threads=1
objdump -d -Mintel --start-address=0x24aee20 --stop-address=0x24aee62 artifacts/node/115/hl-node
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Comparison and limits

The [original census](../RE-002-i3929-harness-same-extent-census/) record 1016
compared an HTTP Request drop with 44/46 equal non-relocation bytes. Its two
field offsets are 224, failing at +15 and +40. The [later generic pair
rematch](../RE-002-node115-harness-rematch-01/) already covers this extent
but leaves the first three calls unidentified. The compiler bytes from
the typed probe here agree exactly with the generic pair. The row layout
inference requires the caller chain, deallocation strides, and entry replay.
No registry change or new window credit.

[Log](offline.log) and [record](census.json) cover one complete window, zero
raw-equal, one relocation-qualified, zero unmatched. Two fresh object builds
agree. 48 of 66 bytes match raw, 46 of 46 outside the five four-byte
relocations with addend -4. Each signed displacement is checked separately.
Both length changes and all 528 single-bit mutations fail. The CFI and all
28 LSDA bytes agree. FDE CIE reference, initial PC, LSDA address and CIE
personality pointer are checked as references, excluded from byte equality.
The personality slot 0x64efa28 resolves to 0x5cad7b0. No vtable transfer
was observed here. Callee identity, complete data and unwind coverage, linked
placement and whole-component identity remain open. No gate change. Next
test whether allocator choice and inlining explain the four switch differences.
