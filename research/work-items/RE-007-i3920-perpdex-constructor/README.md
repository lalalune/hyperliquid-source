# RE-007 / #3920 · FundingTracker construction inside a new PerpDex

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision `6f1628e49f4ed8b7069be7ae845d3c427ec3b7e0`.
The [type ownership record](../RE-001-node115-function-owners/type-owners.tsv)
allocates FundingTracker to risk and its enclosing PerpDex to dex-registry.
This is a cross-component check on DEX creation. No registry row, coverage
increase, ownership reassignment or progress gate is requested.

## Evidence

Can one Rust build reproduce both the constructor and the actual work
performed if a later map's TLS initializer unwinds? The
[#3916 comparison](../RE-007-i3916-funding-tracker-new/README.md) already
qualifies the 953-byte constructor and checks where it calls. Rebuilding that
crate with its original versions and flags reproduces its code, including
the same raw body hash. Its FDE has four extra trailing DW_CFA_nop bytes.
Three cleanup bodies have different extents. The new probe matches those
three, the initializer and the original constructor in one build.

| Complete #115 ELF VA interval (end exclusive) | Operation | Prior build length | New length | Raw equal | Equal outside fields | RELAs |
|---|---|---:|---:|---:|---:|---:|
| 0x44d9510..0x44d98c9 | Construct funding tracker | 953 | 953 | 879 | 870/870 | 20 |
| 0x3f11000..0x3f11053 | Initialize RandomState storage | 83 | 83 | 79 | 79/79 | 1 |
| 0x44dec40..0x44decf4 | Drop an insertion-ordered map | 120 | 180 | 156 | 152/152 | 7 |
| 0x392e0b0..0x392e13b | Drop the set's B-tree | 637 | 139 | 135 | 135/135 | 1 |
| 0x44dd6e0..0x44dd8d8 | Drop the premiums map | 493 | 504 | 484 | 480/480 | 6 |
| **Five complete functions** | | | **1,859** | **1,733** | **1,716/1,716** | **35** |

Zero raw-equal, five normalized-only, zero unmatched among these five
unlinked STT_FUNC sections. With the declared operands placed, 1,859/1,859
code bytes agree, with no excluded bytes. The FDE ranges, CFI programs
including padding, CIE content, personality, LSDA and exception types match
in all five using [the repository comparator](../../../tools/unwind_compare_115.py).
The comparator resolves pointers by their targets. No new instruction bytes
are taken from the capture. Placement checks use observed ELF addresses,
so this is a test of specified bindings rather than a linker layout prediction.

## The field belongs at PerpDex +0x18

[The creation analysis](../RE-007-i3920-dex-creation-success/README.md)
reported a fresh state and a copied, unwritten word. The following joins
resolve both the identity of that state and the role of the unwritten word.

- `0x446a6e4` calls through RELATIVE slot `0x64eaaa8` into `0x44d9510`.
  A .text search for direct rel32 call/jump and RIP-indirect call/jump
  encodings finds that one site. The search does not exclude computed calls.
  The return place in RDI is stack +0x140. At `0x446a723` memcpy copies
  0x170 bytes from there to stack +0x7e0. At `0x446a7ac` RDX points to
  stack +0x7c8. The boxing function `0x38b4bf0` copies 0x200 bytes from
  that base and 0x510 from the separate clearinghouse.
- The [PerpDex writer](../RE-007-i3916-perp-dex-rmp/README.md) loads
  `funding_tracker` at `0x4200f5f`, takes the address at +0x18, then calls
  `0x44da080` at `0x4200f87`. The next field begins at +0x188.
  [The recorded key references](records.json) join each of the nine
  actual key pointers and lengths in this inner writer to an access.
- The B-tree starts at +0x150 in this value. The constructor stores zero
  at stack +8 and +0x18, then copies through stack +0x10 without initializing
  that middle word. The empty-tree drop checks the first word at `0x392e0b7`
  and skips the middle load when zero. A null root leaves the tree height
  unused, consistent with the unwritten PerpDex +0x170. The probe never reads
  unspecified padding or assumes that this word has a particular value.

| Offset inside FundingTracker | Serialized key | #115 field access | Initial state |
|---|---|---|---|
| +0x120 | asset_to_premiums | 0x44da11a | Empty small ring |
| +0 | override_impact_usd | 0x44da248 | Empty insertion-ordered map |
| +0x140 | default_clamp | 0x44da25b | f64 bits 0x3f33a92a30553261, 0.0003 |
| +0x148 | default_impact_usd | 0x44da2d2 | 6,000,000,000 raw units |
| +0x150 | hl_only_perps | 0x44da31a | Empty B-tree set |
| +0x168 | use_binance_formula | 0x44da339 | false |
| +0x48 | perp_to_funding_multiplier | 0x44da364 | Empty insertion-ordered map |
| +0x90 | perp_to_funding_interest_rate | 0x44da38c | Empty insertion-ordered map |
| +0xd8 | perp_to_funding_clamp | 0x44da3b7 | Empty insertion-ordered map |

The writer loads a dword at +0x168. Its callee `0x44fb6f0` uses the low
byte with the MessagePack boolean marker at `0x44fb73a`. No meaning is
assigned to the other three bytes. Key and value projections follow
[the earlier named-writer harness](../../../src/node115-exchange-perp-dex-rmp/src/main.rs).
The empty state constrains layouts and cleanup. It cannot determine every
payload type, financial unit conversion or behavior on populated rows.

## Bindings and failure paths

The [Rust source](funding.rs) uses the repository L1Map, indexmap 2.7.1,
hashbrown 0.15.2 with `allocator-api2` and `inline-more`, and
tikv-jemallocator 0.6.0. Keeping the selected-set iterator and drops
addressable produces an out-of-line iterator call. Only the exact helper
symbols reached by the constructor's emitted relocations qualify. The
constructor reaches the same map-drop section three times.

- [The disassembly](target.asm) shows a four-byte GOTTPOFF field at +45.
  Its psABI initial-exec to local-exec relaxation changes three prefix
  bytes, retaining R15. The Book constructor independently loads TP−0x450
  at `0x38ccab7` and calls the same initializer. PT_TLS spans 0x1180 bytes.
  The fast path advances the first key word four times with wrapping
  arithmetic and retains the second. The slow helper's output is stored
  before setting its initialized byte. No captured TLS code ran.
- Eight PC32 references cover two halves of one empty 32-byte table at
  `0x64887a0`. The object's single absolute pointer relocation agrees with
  the target's RELATIVE link to the all-ff group at `0x450150`.
  Object panic Locations match the path, length, line and column under
  hashbrown 0.15.2 at raw/mod.rs 2489:9 and 169:43. These locations
  distinguish the dependency used here from the earlier projection.
- Four calls to `0x3f11000` have landing pads at +926, +901, +883 and
  +865. The first cleans only the premiums map. The second also cleans
  the empty set and the first index, then the third and fourth include
  one and two additional indexes. A second unwind during cleanup reaches
  the panic slot `0x64df4c0`. The PLT entry at `0x63f0a50` names
  `_Unwind_Resume` via a JUMP_SLOT. Each normal PC-relative field is
  placed as S + A − P. No other instruction bytes are changed.

## Reproduce

Use Linux x86-64, rustc and Cargo 1.95.0, a C compiler and make for the
vendored allocator, Python 3.12 and Capstone 5.0.7. Prepopulate the local
offline Cargo cache with allocator-api2 0.2.22 matching [Cargo.lock](Cargo.lock).
From the repository root run the following commands.

```sh
p=research/work-items/RE-007-i3920-perpdex-constructor
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
```

The [verifier](verify.py) rebuilds the prior crate, builds the new probe in
two fresh directories with ThinLTO, eight codegen units and overflow checks,
runs two selected Rust tests, and recompiles the second source with changed
defaults. The only path remap is for the target's vendor prefix in panic
metadata. The two tests run the Rust reconstruction using empty state and
independent maps at the two extreme key values. They do not run the node.
The [offline log](offline.log) records the capture command with `--record`.
Default replay compares the generated files to those captured here.

[helpers.bin](helpers.bin) contains the four unlinked helper bodies in
table order. The constructor is byte-for-byte equal to the
[existing object capture](../RE-007-i3916-funding-tracker-new/body.bin).
[records.json](records.json) contains the complete comparison offsets, placement
map, source and target frame records, raw altered-defaults body and results.
All 3,718 one-bit source/target byte changes, 35 shifted bindings and 424
frame-byte changes were rejected. Changing all three defaults changed nine
bytes outside relocation fields. A preliminary layout-only build folded
the TLS loads and produced 452 bytes. Leaving out the allocator feature
produced a 154-byte index drop. Disabling overflow checks in a separate
object trial reduced it to 90 bytes and changed the constructor's unwind
metadata. These trials contribute no coverage.

## Remaining boundary

The same build's two deeper B-tree `dying_next` specializations remain
different. At `0x3905a40` only 137/906 bytes outside relocation fields
agree in a 938-byte extent. At `0x390d330` the object has 850 bytes versus
834, so no aligned comparison applies. The [independent dependency
windows](support.json) replay both addresses raw-equal and check six other
bodies, including the outer writer and personality routine. Those projections
do not close the two same-build gaps. A next test is to compare how the two
iterator specializations order their empty-root branches when built with
their other callers. This packet makes no claim of whole-ELF identity,
runtime equivalence, caller completeness or a finished DEX registry.
