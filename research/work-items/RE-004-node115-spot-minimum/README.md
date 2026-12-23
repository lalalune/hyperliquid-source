# RE-004 #3908 · Spot minimum at 0x22f0470

Assets, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT Rust probe, reference ea08a19031. Static analysis only. Addresses
are ELF VAs with exclusive ends. The question is whether both checked
products, the exemptions and the quote error can be reproduced together.

## Evidence

FDE 0xcfaa38 covers [0x22f0470, 0x22f06b8), file offset 0x22ef470.
Scanning .text for E8 transfers and decoding each enclosing FDE gives
two direct calls. Both callers fill a request with the flag at +61 set
to one. Their success comparisons use 0x800000000000001b.

| Caller FDE | Flag store | Call | Compare |
| --- | --- | --- | --- |
| 0x23f0a80..0x23f5453 | 0x23f134c | 0x23f1369 | 0x23f1384 |
| 0x2894fa0..0x28957ad | 0x2895587 | 0x28955a0 | 0x28955b6 |

Observed in [the full comparison](census.json) and the instructions below.
Names and side interpretation follow the [spot book entry](../RE-010-node115-exchange-spot-book-entry/)
and [outcome order](../RE-010-node115-exchange-outcome-orders/) paths.

- RDI points to output, RSI to state and RDX to the request. If +61 is
  set, 0x22f04e1 calls through 0x64e4f78 to 0x3c0f570 with the 20 bytes
  at +40, pair at +16, size at +24 and side at +60. True skips all
  product checks. Otherwise 0x22f050d calls 0x3d1a070 via 0x64e4f80
  with state+16 and pair to get the minimum.
- The unsigned multiplies at 0x22f0519 and 0x22f055f each reject carry
  or a result above 0x7ffffffffffffffe. The first uses limit at +32.
  Side one selects the bid at +0 and takes the greater price. Side zero
  selects the ask at +8 and takes the lesser. Zero on the opposite side
  falls back to limit. At 0x22f05ea a second product at least the minimum
  passes. Only a smaller valid product can use either all-FF or all-EE
  exemption. The comparisons cover all 20 bytes.
- Rejection indexes a 32-byte pair row and uses its +8 word to select
  a 344-byte token row. The bounds and unwrap Locations resolve to
  l1/src/spot_meta.rs 590:25 and 119:33 respectively. A nonempty name
  uses pointer +56 and length +64. The error writes capacity, pointer,
  length and the signed conversion of the minimum divided by 1e8.
  Zero length takes the dangling pointer 1 path.

## Implementation and comparison

[probe.rs](probe.rs) uses the locked allocator from the pair indices
harness. The two domain calls remain external Rust ABI declarations.
Other error variants model the observed niche count only. In a scratch
build the short-circuit price predicate spilled the bid and gave 499
raw-equal bytes. Using then_some and map_or for the optional opposing
price spills the ask as in #115.

Two builds give 528/584 bytes raw equal and no differences outside
14 four-byte RELA operands. [bodies.bin](bodies.bin) is the unplaced
STT_FUNC. Each field is checked as an instruction-ending RIP displacement,
PC32 or GOTPCREL with addend -4. The checker resolves the GOT slots,
including the memcpy GLOB_DAT, compares all four constant payloads and
checks both target Locations. The probe has its own diagnostic locations.
The CIE and FDE range and CFI agree, excluding the FDE pointers to the
CIE and code. No LSDA or vtable operand occurs here.

The checker rejects an edit at each source byte and a one-byte shift of
each destination. Recompiling with ED in place of EE gives identical
unplaced instructions. Data comparison rejects both 0x4557b0 and
0x450f10. [offline.log](offline.log) includes seven synthetic Rust tests
covering opposite prices, both overflows, threshold equality, exemptions
and single-byte changes, early exit, empty and nonempty names and both
invalid indices. Tests supply the hook results and never run node code.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7, pyelftools 0.33 and Rust 1.95.0. [replay.sh](replay.sh) builds
offline with overflow checks, optimization level 3, four codegen units
and ThinLTO. Only the Rust test executable runs.

```sh
p=research/work-items/RE-004-node115-spot-minimum
bash "$p/replay.sh" >work/minimum.log
cmp "$p/offline.log" work/minimum.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
elf=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x22f0470 --stop-address=0x22f06b8 "$elf"
objdump -d -Mintel --start-address=0x23f1301 --stop-address=0x23f138d "$elf"
objdump -d -Mintel --start-address=0x289554c --stop-address=0x28955ca "$elf"
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

## Limits

One relocation-qualified assets window, zero raw-identical functions.
No credit for other copies. No gate change. The full error type, helper
implementations, indirect callers, original dependency graph, diagnostic
placement and whole-component identity remain open. Next trace how
0x2894fa0 supplies the two prices at 0x28955a0.


## Review fix, 2026-12-23 (assets lead)

Node 115 loads the panic Location `l1/src/spot_meta.rs:590:25` in 0x22f0470; the harness had that code in `probe.rs`.
It is now `Meta::pair and Meta::token` in `l1/src/spot_meta.rs` (a `[path]` module, placed on that line and column) and
`replay.sh` passes `--remap-path-prefix PACKET/=` so rustc writes the file name as node 115 does.
The token lookup unwrap that #115 reports at l1/src/spot_meta.rs:119:33 moved there too (Meta::token, line 119, column of unwrap). replay.sh also remaps the local rust-src to /rustc/COMMIT. bodies.bin is unchanged; census.json changed in symbol hashes and in these two Locations (it had recorded probe.rs:116:14 and probe.rs:110:33).
After the change `tools/panic_locations_115.py` reports 0 first-party Locations without harness code.
