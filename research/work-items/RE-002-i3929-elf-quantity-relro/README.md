# RE-002 #3929 · From quantity vtables to the formatting GOT

RR04, assets. Linux x86-64 node #115 `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs with exclusive ends. Static only. Source reference f8b2d5e869, following the Expected probe.

## From the object comparison to a PIE

The [quantity study](../RE-002-i3929-elf-quantity-tables/) found 45
tables for seven private quantities in relocatable objects. Can one
linked image reproduce the tables and the methods, including both
GOT indirections to the formatting code? [check.py](check.py) uses
[build.sh](build.sh), the [Expected build](../RE-002-i3929-elf-expected-relro/build.sh)
with the profiling and stats features of tikv-jemallocator 0.6.0.
Its 64-unit ThinLTO PIE retains both static and dynamic relocations.
Two fresh build paths gave the same SHA-256
`9376dcad806c298f8299441a69d414db006ce34b860c5cdbceb69a128d4f2dbb`.

For each compiler table, the single absolute relocation at +24 selects
a named private visitor's Expected::fmt. Its RELATIVE addend selects
the same address. Cross-check the 380 incoming LEAs from the prior
log by decoding their FDEs again. The [records](records.json) give
the caller start and instruction VA per site. The [raw log](offline.log)
lists all 45 table VAs including NtliPriv at 0x642e358, PxPriv at
0x642e378, WeiPriv at 0x6431d50, SziPriv at 0x6431d70 and NtlPriv at
0x644f818. The [compiler excerpt](vtables.bin) holds one linked
32-byte table per type. Shared byte shapes alone cannot name the type.

Each method uses the empty suffix pair at +13 and selects exactly one
of the seven templates at +37. Its +25 selects a Display shim. Three
distinct 19-byte shims each have seven method users. Their single
GOTPCREL field at +15 resolves through the same RELATIVE at 0x64df720.
Both formatting helpers match complete FDEs with equal unwind records.

| Source edge | #115 destination | Raw equal | Outside fields |
|---|---|---:|---:|
| 21 Expected methods | 141 bytes each | 2397/2961 | 2373/2373 |
| Display | 0x24a7c50, 0x46dd7f0, 0x5616320 | 46/57 | 45/45 |
| Formatter::pad | 0x64df720 to 0x167fa70 | 1049/1065 | 1049/1049 |
| format_inner | 0x64df6e8 to 0x141e3a0 | 365/408 | 364/364 |
| sdallocx | 0x64df4a0 to 0x635de30 | 155/165 | 149/149 |

F rows give source start, target bounds and FDE, unwind result,
raw count, both hashes and the four-byte PC32, PLT32 or GOTPCREL
field offsets, plus two REX_GOTPCRELX and one GOTTPOFF for jemalloc.
Of 27 distinct bodies, 15 frames agree and 12 differ
by CFA padding. The two movdqa operands of pad select the exact
16-byte inputs at 0x455d90 and 0x455ff0. Each unwind PLT entry
resolves through JUMP_SLOT to _Unwind_Resume.

## Allocator placement

The first probe without profiling and stats gave 152 bytes at the
sdallocx edge versus 165 in the node. The second build uses GCC
13.3.0-6ubuntu2~24.04.1 with both features, as in the earlier
[jemalloc source link](../RE-002-node115-jemalloc-source-link/).
It recovers the full body at the end of both cleanup paths. Its
static relocations identify the same four symbols and addends as
the earlier placement record. The relaxed instructions address two
BSS tables (0x67277c0 and 0x6727a00), the 2,632-byte thread-local
initializer and the default path at 0x635c6d0. The initializer is
byte-equal at probe .tdata +32 and at the end of node .tdata.
The signed thread offset changes from -2680 to -4264. Using the
four prior bindings on the rebuilt instructions yields 165/165,
including the immediate at +47. Flipping one bit at every position
fails full equality. This reuses the prior layout result and gives
no separate credit for the same function.

## The other format_inner and pad references

The linked objects also resolve all seven GOT calls in format_inner
and the character count call at pad +189. The latter uses 0x64e1ee0
to 0x1681020, 1,464 bytes with five PC32 fields. The allocator entry
0x6355830 has the same two relaxed loads and thread offset shape
as the deallocation entry. The 448-byte fmt::write at 0x1680500
agrees without masks. Fields +241 and +372 in format_inner share
handle_error and +396 returns to the same sdallocx. The error path
selects an 86-byte literal and the same unwind PLT entry as the
quantity formatters.

The three further data references agree on 104 bytes and six slots.
At 0x63f3d50 the 48-byte String writer has a drop slot, size 24,
alignment eight and write_str, write_char and write_fmt. The 32-byte
table at 0x63f3ca0 selects fmt::Error Debug. The 24-byte Location at
0x63f3d80 gives alloc/src/fmt.rs line 655 column 14 with the matching
72-byte compiler path. These three previously audited records receive
no new windows. Each method matches a complete FDE and removing any
slot fails. Across the expanded set of 37 distinct code addresses,
6,574/7,290 raw and 6,526/6,526 outside 191 fields agree. There are
25 equal frames and 12 padding differences. Code counts include
the smaller comparison above.

## Limits and replay

45 distinct assets tables give 1,440 equal file bytes including
360 zero slot bytes. Actual method assignments come from #115.
Controls reject altered headers, omitted and shifted relocations,
wrong addends, shifted templates and vector inputs, short methods
and changed opcodes. The registry uses the
[orderbook emitter](../RE-006-i3915-orderbook-expected-vtables/vtables.py).
Only table windows are added. No code, GOT, literal or gate credit.
The allocation follows the type-specific quantity implementations.
Public wrapper identity, helper-internal operands and the final link
remain open. Next follow the five internal references of do_count_chars
and the two String::write_str calls.

Run from the repository root with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and Rust 1.95.0 (LLVM 22.1.2) on Linux x86-64.
For registration append `--register` to the checker and regenerate
with `make catalogue`. No captured or probe executable runs.

```sh
set -eu
p=research/work-items/RE-002-i3929-elf-quantity-relro
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/i79C work/i79D; do
    bash "$p/build.sh" "$d"
    python3 -B "$p/check.py" "$d" >"$d.quantity"
    cmp "$d.quantity" "$p/offline.log"
done
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

## Rebuild on 2026-12-22

The probes were built again in another checkout and on another machine
before registration on current main. The checkout path is part of the
probe's strings, so its file digest and link addresses differ from the
first build described above. The checker therefore prints the probe
digest without requiring one, finds probe functions through their pairs
instead of fixed probe addresses, and no longer requires an exact number
of raw-equal bytes in relocation fields. The logs hold this rebuild, so
raw counts in the text above can differ from them by accidental matches
inside relocation fields. All object bytes, pointer slots, nonrelocation
comparisons, helper results and controls are unchanged.
A second checkout at a different path will print other probe addresses,
so compare its log with these in the target columns only.
