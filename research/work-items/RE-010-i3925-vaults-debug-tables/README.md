# RE-010 #3925 | Six Debug vtables for vault records

Vaults, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 7cc35235ab. Do typed fields resolve the ten remaining
name and vtable references of the two vault Debug implementations?
Static comparison. No gate or additional first-party interval claimed.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (59807616e,
LLVM 22.1.2), cargo 1.95.0, Python 3.12.3, Capstone 5.0.7 and
pyelftools 0.33. Start with fresh work/v28 paths. Reuse the adjacent
tracker packet's locked chrono 0.4.38 build.

```sh
set -eu
p=research/work-items/RE-010-i3925-vaults-debug-tables
d=research/work-items/RE-010-i3925-vaults-tracker-entry
for dir in "$p" "$d"; do (cd "$dir" && sha256sum -c MANIFEST.sha256); done
bash "$d/build.sh"
bash "$p/build.sh"
python3 "$p/check.py" >work/v28/debug.log
cmp "$p/offline.log" work/v28/debug.log
```

Use --write to regenerate records.json, object.bin and placed.bin.
No captured or probe executable runs. The two ThinLTO builds with
overflow checks agree on the ELF, object fields and frames. Across
paths symbol equality classes are compared. The Debug formatting
pattern for the two quantities follows the MIT implementation in
RE-004-i3908-p02a-small-readers/harness/l1/src/names.rs.

## Observations

Complete .text FDEs and compiled STT_FUNCs. Addresses are ELF VAs,
end exclusive. Outside excludes only four-byte object PC32, PLT32
and GOTPCREL fields. The last eight are supporting comparisons only.

| Range | Object raw | Outside | Fields | Placed |
|---|---:|---:|---:|---:|
| 0x44dbab0..0x44dbb55 | 126 | 125 | 10 | 165 |
| 0x44e5c60..0x44e5d3d | 189 | 189 | 8 | 221 |
| 0x46dcd10..0x46dcdd7 | 165 | 163 | 9 | 199 |
| 0x46a69d0..0x46a6a94 | 162 | 160 | 9 | 196 |
| 0x44e5af0..0x44e5c15 | 261 | 261 | 8 | 293 |
| 0x3d52360..0x3d52488 | 266 | 264 | 8 | 296 |
| 0x44dbcf0..0x44dbe78 | 356 | 352 | 10 | 392 |
| 0x1628bc0..0x1628dcf | 503 | 503 | 6 | 527 |
| 0x162a760..0x162a996 | 538 | 538 | 7 | 566 |
| 0x1688450..0x16884cc | 100 | 100 | 6 | 124 |

The two registered outer bodies already have 145 and 201 equal
bytes after partial placement. The typed objects reproduce their
original compiler hashes. The 199-byte formatter of &Ntl has one
masked hit, corroborated by the function address operand at
0x41ca200 +26. The 196-byte direct Ntli formatter is distinct.
All ten 24-byte CIEs agree. After moving the CIE distance and initial
PC, eight FDEs match in full. Both chrono FDEs are 80 vs 76 bytes.
Each differs in the length word and four extra trailing DW_CFA_nop
bytes. Both frames are retained. None has an LSDA.

## Inferences and controls

Blank all ten placement targets together. The rebuilt executable
orders six contiguous 32-byte Debug tables as f64, &Ntl, Ownership,
Ntli, Time and &Time. The final field of each derived record is
passed by an extra reference. Use the unique RELATIVE addend for
0x44e5c60 to anchor the third method slot. This predicts the block
[0x648c6c0,0x648c780). Check all size, alignment, drop and method
words. The f64 twin at 0x646a1c0 has the same contents and method
but substitution fails raw comparison. The ordering is a link
layout hypothesis, not a general Rust ABI rule.

The unique OwnershipUserStatebasis pool selects the three names.
Of 37 fraction substrings just three are eight-byte aligned. Exclude
continuations after a space or underscore and before a letter.
This is a pooling heuristic. Four other labels are unique. The
finish pair comes from 0x167f7c0 +120/+141. Use unique GOT slots
for the core formatters at 0x167f870 and 0x167d950. For &Ntl use
the signed peer at 0x46dcc40 with the unique Ntl) pool and the
unsigned integer GOT slot shared by 0x44e61c0 and 0x44dbf30.
Its RELATIVE addend 0x1689420 alone is ambiguous. Check the Perp
string through the shared static at 0x6493628.

For Ntli the nine references match the signed peer directly.
An initial single Time wrapper reproduced the 293 and 296 byte
bodies but left their child unresolved. With two nested Time wrappers
the compiled calls reach the same 392-byte Debug implementation.
The 392-byte objects have three masked hits. Select the nearest
to Ownership, then derive all ten destinations from both other copies
at 0x26a11e0 and 0x4e39390. Both reference the same date and time
GOT slots for 0x1628bc0 and 0x162a760. Their literal and padding
references also predict the outer two writers. This distinguishes
the Time matches from e.g. 0x4545530, which references Perp.

For chrono 0.4.38 both same-build GOT slots in the 392-byte function
resolve to the compiled date and time methods. Use the target GOT
inverses of 0x1688c00, 0x1688a20, 0x1680500 and 0x1680cbf.
Of eight internals.rs 264:27 Locations only one immediately follows
the pair of date/mod.rs 335:54 and 325:50 Locations. The build path
prefixes differ. The pointer 80 bytes after the selected Location
references the minus sign in the SystemTimeError and UTC string pool.
Choose the nearest of eight complete copies of the rebuilt 733-byte
lookup table and the nearest of seven complete copies of the 30-byte
three-format sequence to that pointer's referent. The eight-byte
date format occurs once. These are layout hypotheses. This extends
the earlier thinlto-constant-references and thinlto-external-slots-link
partial comparisons without registering any dependency bytes.

Without the three additional f64 Display, LowerExp and UpperExp
function pointers the same-build Debug method was 117 bytes. Its
shortest decimal and exponent paths omitted mov edx,1 and xor edx,edx.
Retaining those methods restores the 124-byte body. The six bindings
are inherited from RE-002-node115-std-formatters-link, with equality of
the complete unplaced hash, three literal contents and the three
jump symbols. This reuses that packet's placement evidence.

Write S + A - P only to zero compiler fields. All addends are -4
except the scalar compare at 0x1688450 +48, with -5 due to the trailing
predicate byte. The complete 2,979 placed bytes have one raw hit
per interval. Reject every non-field low-bit flip, shifted mask,
shifted start, truncation and changed placed field.
records.json separates predicted and observed destinations.

## Remaining gaps

No global layout or runtime identity claim. These comparisons preserve
the existing Debug registry lineage and add no new vault intervals.
The two chrono frame lengths and the transitive decimal, exponent,
calendar and padding helper bodies remain open in this build. Next
compare the three float tail targets with their compiled counterparts.
