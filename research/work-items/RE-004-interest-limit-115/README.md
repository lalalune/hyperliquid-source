# RE-004 #3908 · When does 0x447ab80 clear mark prices?

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 6de0f6d0d5. This is a compiled comparison for one complete
621-byte FDE. [Inventory](../RE-004-node115-assets-mapped-inventory/inventory.tsv)
and the [residual ledger](../RE-001-node115-fde-residual-ledger-s3/residual.tsv)
assign this body to assets. The [exchange overlap](../RE-001-node115-function-owners/double-claims.tsv)
leaves source ownership provisional. Count the range only once.

The [earlier behavioral study](../RE-006-open-interest-gate-115/README.md)
supplied caller leads and the price list interpretation. See also
`src/action-dispatch/src/reference_oracle/prices.rs`. The independent Rust
here tests the aggregate branch, including ownership on unwind, against
the static image. Row filtering, the total fold and clearing are interfaces.

## Reproduce

From the repository root on Linux x86-64 with the LFS image and vendored
dependencies present, use rustc 1.95.0 (LLVM 22.1.2), Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33.

```sh
p=research/work-items/RE-004-interest-limit-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
elf=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x447ab80 --stop-address=0x447aded "$elf"
objdump -d -Mintel --start-address=0x44e4950 --stop-address=0x44e4a0d "$elf"
objdump -d -Mintel --start-address=0x3dc86b0 --stop-address=0x3dc87d4 "$elf"
objdump -d -Mintel --start-address=0x3cc57c0 --stop-address=0x3cc5978 "$elf"
readelf -rW "$elf" | grep -E '64e79c0|64eaac0|64e5a68|64df6e8|64e0c10|64df6a0|64df4a0|64ee178|648ba38|648c5b0|64e9230'
```

[replay.sh](replay.sh) obtains tikv-jemallocator from the locked offline
build of `src/node115-risk-spot-keyed-refresh` and compiles the MIT
[finite clamp](../RE-004-i3908-qtys-finite-clamp-scale/harness/hl_num.rs)
as a one-unit rlib. It builds [gate.rs](gate.rs) twice at opt-level 3,
overflow checks on, ThinLTO and 16 codegen units. The comparison reads
the saved objects before linking. Only the independent Rust tests run.
No captured process or compiled library is loaded. Outputs go to work/.
[offline.log](offline.log) records stdout from the initial
`bash "$p/replay.sh" --write`, including versions and input hashes.
Cargo emitted vendored static-mut and architecture cfg warnings.
Ordinary replay requires both builds to reproduce the packet.

## Observations

Addresses are ELF VAs, ends exclusive, with .text file offset VA minus
0x1000. [records.json](records.json) preserves complete target bytes, frame
records, relocation tables, constants, checked xrefs and comparison counts.

* 0x2bf2566, 0x2bf3165, 0x54ce093, 0x54ceca3, 0x54cfd61 and 0x54d5a8a
  call through RELATIVE slot 0x64e79c0 to [0x447ab80,0x447aded).
  RDI receives the 104-byte result. RSI is the owner, RDX the input
  lists and RCX a word passed by address to 0x366ce20 at 0x447aba4.
  Only after that call does signed minimum at owner+0x378 bypass the fold.
* The gate reads cap at owner+0x478, takes pointer and length at lists+0x20
  and +0x28 with 16-byte stride, calls 0x3dc86b0 and 0x3cc57c0, then
  calls 0x44810d0 through 0x64eaac0 at 0x447abef. RAX unequal to one
  jumps to the 0x366cc80 call without the aggregate text or cap check.
* For tag one, RDX converts as a signed integer to binary64, multiplied
  by 0.1 (0x4593e0). A nonfinite product maps to zero, otherwise the
  bounds are ±2^63 (0x459808 and 0x459360). A high-bit cap branches
  at 0x447ac66 to unwrap failure with location 0x648ba38,
  `l1/src/qtys/mod.rs:847:1`. The cast truncates with a high saturation
  check against 2^63 minus 1024 (0x458e50). Signed less or equal
  at 0x447ac8a returns the filtered lists.
* Strict excess formats the original total and cap divided by 1,000,000
  (0x4599a0), using the 111-byte template at 0x44caf1. Three words of the
  resulting string are loaded before possible growth at 0x447ad0d.
  The gate appends at lists+0x50, increments length, then calls 0x366cc80
  at 0x447ad3a. Growth failure releases the pending allocation when
  present. Cleanup drops the lists via 0x44e4950 and resumes through
  0x63f0a50, whose PLT slot resolves to _Unwind_Resume.

## Interpretation and controls

The model treats the optional input as opaque, the 16-byte rows as
(asset, price), and the calls as filter, clone mark rows, build prices,
fold to an optional total and clear marks. The map model keeps the last
equal key after stable sorting and selects a tree above 64 unique keys,
otherwise a compact deque. These helper types and names remain inferences.
Six tests substitute observable filter, clear and fold boundaries. They
cover layout and order, absence, the invalid cap panic, 64/65 keys with
duplicates, signed extremes and binary64 rounding. For cap 2, totals 20
and 29 pass and 30 clears. At i64::MAX the scaled result rounds to
922337203685477632. The fixtures alone cannot establish target behavior.

An inline clamp and ordinary push produced 600 bytes. Separating the
clamp produced 604. Taking the owned string before push recovered the
three loads before growth. A non-unwinding boundary experiment reached
the target length but failed the exception table comparison. The retained
build allows Rust unwinding.

[compare.py](compare.py) requires complete section and FDE extents and
uses the [aggregate comparison](../RE-004-aggregate-update-115/check.py)
to validate actual RELA offsets, kinds, symbols and addends. Only the
four-byte displacement of each listed relocation can vary. Each must
resolve to its recorded destination and placement must reproduce every
byte. For Capstone's 16-bit disp_size report on 66 0f 2e, the decoded
offset, trailing signed disp32 and RIP-relative operand are checked.
The frame comparison excludes link placement, personality address and
trailing CFI padding for the gate. Its 28 LSDA bytes agree exactly.

| FDE | Raw equal | RELA fields | Equal after placement | Same-size masked matches | Rejected mutations |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0x447ab80 | 527/621 | 24 | 621/621 | 1 | 645 |
| 0x44e4950 | 169/189 | 5 | 189/189 | 10 | 194 |

Each target byte was flipped independently and each destination shifted
by one. [bodies.bin](bodies.bin) contains the raw compiled gate alone.
The cleanup is support only. Its five allocator references include a
register-indirect loop and a tail jump. Its CFI agrees and neither side
has an LSDA.

## Remaining gaps

The clone is 289/292 bytes in length and the map build is 439/440.
The latter calls a sort directly where the target goes through slot
0x64e9230. The six-byte filter and clear wrappers stand in for 990 and
412 bytes. No credit for those four, the external fold, formatting,
growth, allocator, panic routines or runtime. Constant operands, template,
panic text and vtable header are checked. The target location and vtable
function pointer are recorded without proving source identity. No
whole-ELF, component identity or progress gate claim. Can a separately
compiled sort reproduce the indirect call and close the map builder?


## Review fix, 2026-12-23 (assets lead)

Node 115 loads the Location `l1/src/qtys/mod.rs:847:1` in 0x447ab80: the unwrap of the checked u64 -> i64 conversion
of the cap is attributed to a macro invocation on line 847, column 1. The harness had `i64::try_from(cap).unwrap()`
inline in `gate.rs`. It now comes from `signed_from_unsigned!(Cap)` invoked at `l1/src/qtys/mod.rs:847:1` (a `[path]`
module; type and macro names are provisional), and `replay.sh` passes `--remap-path-prefix PACKET/l1=l1`.
The built object lists `l1/src/qtys/mod.rs:847:1`; bodies.bin and records.json are unchanged, and
`tools/panic_locations_115.py` reports 0 first-party Locations without harness code.
