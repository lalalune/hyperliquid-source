# RE-010 #3924 · Linking the special-address checks

Component action-dispatch. Linux x86-64 node #115, ELF virtual addresses.
The target is `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree c1963fc650. Static comparison only. No node, visor or
linked probe execution.

## Question and result

Can one Rust build and link reproduce the address enumeration and its
two consumers without supplying the observed reader operands? The
[earlier placement analysis](../RE-010-i3924-action-dispatch-got-peer-placements/)
left multiply occurring literals open. In particular, a search for the
individual DEAD constant cannot establish which copy the iterator reads.

| #115 FDE, end exclusive | Unlinked raw | LLD raw | Equal outside remaining fields | Linked unwind |
| --- | ---: | ---: | ---: | --- |
| 0x4200710..0x42009c2 | 644/690 | 660/690 | 650/650 | equal |
| 0x42009d0..0x4200a4e | 122/126 | 126/126 | 126/126 | equal |
| 0x4200a50..0x4200d89 | 705/825 | 805/825 | 797/797 | four extra CFA padding bytes |
| 0x4200d90..0x4200e89 | 248 vs 249 | 248 vs 249 | excluded | range and CFA differ |

One raw-equal FDE, two relocation-qualified and one unmatched. The first
three have 1,471/1,641 unlinked and 1,591/1,641 linked raw-equal bytes.
All 1,573 outside the remaining 17 four-byte fields agree. Those fields
are ten GOTPCREL uses of memcmp and seven PC32 constant references.
Their predicted destinations all agree with the node. No operand is
patched. No byte comparison is made over a prefix of the shorter
candidate. The three aligned windows are already registered. This packet
adds a joint layout result and counts no additional text windows.

## How the placements are obtained

1. Decode the external indirect call at 0x2c2093a and resolve its slot
   0x64e7a98 via R_X86_64_RELATIVE. This sets the first code VA. Use
   the observed function order in [layout.ld](layout.ld). LLD places the
   other three symbols with 14, 2 and 7 bytes of alignment. All 23 bytes
   are 0xcc in both images, outside the function extents. The short
   selector's independently observed callers at 0x28ce4cd, 0x538da56
   and 0x5398876 all use the slot for the second symbol, 0x64e6b00.
2. A preliminary link uses arbitrary table, literal and GOT bases.
   The third symbol's VA has one RELATIVE slot, 0x64e7140. Both readers
   use it to look up a 20-byte key. The linked class predicate tail jump
   also reaches the actual fourth symbol. In the compact shared object
   memcmp occupies the next GOT entry. In #115 its GLOB_DAT slot is
   0x64dfb50. The checker resolves that import by name.
3. Search aligned node .rodata positions using only the first two
   compiled arm destinations and signed offsets relative to each
   candidate table base. Exactly one fits, 0x7c7548. The second link
   reproduces all 30 distinct key cells (120 bytes), including the
   other 28 held out from the search. Validate every cell relocation
   and both images' instruction boundaries. The adjacent six-cell
   range table begins at 0x7c75c0. All six destinations differ. See
   [records.json](records.json) for both tables and all four bodies.
4. Search for all 22 compiler-emitted low-address sections as a single
   block in section order. There is one occurrence, 0x7c8803..0x7c89bb.
   Its 440 bytes and all 22 displacements agree raw. This resolves the
   repeated literals by their neighbours. The block starts with DEAD,
   0800, 0813, 0801 and ends with 0814. Moving only this block by
   20 changes each of the 22 displacements by 20 and leaves every other
   byte of the four linked bodies, padding and both tables unchanged.
5. The compiler also emits seven aligned 16-byte splats. Count every
   aligned occurrence in .rodata. For each possible leftmost address
   take the first candidate of each kind at or after it. The shortest
   covering interval is unique, from 0x450d20 to the final vector at
   0x4543c0, with one candidate per kind inside. This clustering rule
   is an inference tested against the seven reader operands. The linker
   still packs its own vector pool separately at an arbitrary base.
   No address from inside a compared reader is a placement input.

The matched data comparison spans 120 table, 440 low-address and 112
vector bytes. Earlier packets already cover the table and individual
keys. These are overlapping comparisons. Only two dynamic relocations
are present in the small link. No vtable is required by these four
functions. The memcmp implementation, other consumers, absolute frame
placement, global GOT layout, surrounding data and full component
identity remain open. No gate change.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0 (59807616e) with bundled rust-lld.
The [driver](verify.py) runs two builds under work/ with Rust 2021,
opt-level 3 and overflow checks. It builds keys as an rlib with one
codegen unit and the consumer crate with ThinLTO and 16 units. No
external Rust dependencies. Each object body must agree with the
[original special-address](../RE-010-node115-special-addresses/) or
[fixed range](../RE-010-node115-fixed-range-42009d0/) Rust build.
The exact driver arguments, including shared linking with -Bsymbolic,
--no-relax, --emit-relocs and --eh-frame-hdr, are in build and link.
Frame comparison uses tools/unwind_compare_115.py on the two linked
images. Neither has an LSDA for these functions.

```sh
p=research/work-items/RE-010-i3924-linked-special-addresses
python3 -B -m unittest -v tests.test_action_dispatch_fixed_range_115 tests.test_action_dispatch_special_addresses_115
python3 -B research/work-items/RE-010-node115-special-addresses/verify.py --rebuild
python3 -B research/work-items/RE-010-node115-fixed-range-42009d0/verify.py
python3 -B "$p/verify.py" | cmp - "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

Seven prior tests pass, including the layout negative and 42 paired
family traces from the earlier range analysis. Each fresh link rejects
2,336 one-bit changes, one per byte of the three aligned readers, their
padding and the matched data, including displacements within the 17
residual fields. See [offline.log](offline.log). Next isolate the
prefix switch and endpoint construction in the fourth function. Its
first push and subsequent CFA advances differ even though both
versions call memcmp twice through the expected import on the long path.
