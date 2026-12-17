# RE-009 · Directory set diagnostics in three checkpoint scanners

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` plus local storage work.
Only independently authored offline probes ran. The target is static input.

## Call chains

The [listing](../RE-009-node115-checkpoint-listing/README.md) produces
ordered full strings. Each scanner references the same 24-byte literal
prefix at 0x435937 with a Debug argument. The callback address is loaded
twelve bytes before the literal address. The caller sites and all four
levels of each call chain are checked against the ELF.

| Scanner | Callback site | Set | Entries | Iterator | Quoted element |
| --- | --- | --- | --- | --- | --- |
| 0x25d3f20 | 0x25d47ae | 0x23377f0 | 0x25f8440 | 0x2389250 | 0x2d48220 |
| 0x4468e30 | 0x446968e | 0x457dcf0 | 0x41c6d50 | 0x37c69d0 | 0x44dbc00 |
| 0x59ffa30 | 0x5a002be | 0x5431b10 | 0x50ede10 | 0x513d6b0 | 0x4f0d8d0 |

The sets write braces and pass a 72-byte iterator to the entry writer.
Three next calls, four quoted-element calls and punctuation distinguish
the compact and alternate branches. The alternate writer uses the
24-byte padding writer at 0x64078f8. The three iterators decrement the
remaining count at +64, descend through +0x118 and access strings at a
24-byte stride. Two failure locations identify navigate.rs lines 534
and 161 in alloc. The 20-byte quoted callbacks have prior owners. All
three are compared without new credit.

The first scanner also formats a rejected vector at 0x25d45ee.
Its 0x23203c0 callback walks references. The table at 0x6433500 leads
to 0x2d49480, which dereferences twice and dispatches to 0x1689750
through 0x64df700. The [earlier rebuild](../RE-009-node115-checkpoint-scan-errors/README.md)
for 0x3d9e9c0 and 0x44dbb60 supplies the two bodies. The new comparison
checks the first scanner's distinct slots and relative operands.

## Reproduction and negative results

Run `bash research/work-items/RE-009-node115-checkpoint-set-debug/check.sh`
from the repository root with rustc 1.95.0, nm and Capstone 5.0.7.
To regenerate the two vector inputs run the sibling checkpoint-scan-errors
check.sh with its cached locked Cargo dependencies. See validation.txt for
two directory builds and an offline replay of that earlier packet.

The probes use the installed sysroot. build.sh records the ThinLTO
import thresholds and codegen units. These experimental choices recover
local boundaries. The original flags are unknown. In names.rs, formatting
the referenced value reaches the target BTreeSet implementation. An
additional reference prints the same text and matches the 181-byte
extent, but differs at 13 unmasked positions. Its comparisons are retained.
The same build's iterator is 502 bytes against 534. traverse.rs checks the
map iterator with a unit value against sorted strings and exhausts it
after the last item. A single codegen unit recovers the full next body.
The fixtures compare compact and pretty output with empty, single, split
and multi-level trees, duplicate strings, non-ASCII and escaped text.

Each target FDE has a full instruction decode. records.json preserves
target bytes, object ranges in rebuilt.hex, relocation fields, raw
differences and destinations. Only four-byte displacement fields are
masked. Flipping bit zero at every byte independently is rejected by
the combined byte and destination checks. Eleven comparisons cover
4,128 bytes, 3,868 raw equal. The three set callbacks, three iterators
and rejected-vector callback at 0x23203c0 already have registry entries.
The four additional Rust core windows cover the three entry writers and
the reference callback at 0x2d49480. Of their 1,778 bytes, 1,617 are
raw equal. The verifier checks all 43 four-byte relocation fields.
No first-party scanner, complete linked layout, or full storage identity
is claimed.

The original report at `bc956880c6` failed the strict JSON replay because
two Rust symbol suffixes and the anonymous table label at offset 79
differed from the pinned scan-errors records. Replaying with those inputs
produced `anon.2` for the borrowed list table. Both source bodies,
all target bytes, relocation fields, resolved addresses and negative
controls are unchanged. The verifier still compares the entire report.
