# RE-008 #3928 · What happens when CStaking receives MessagePack binary data?

Staking, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs. Reference checkout 84c1f23fec, base a8951b7625. The [prior decoder
study](../RE-008-alt-state-type-decoders/) left 0x48099b0 as a possible
forwarding stub. This body constructs two different errors locally.

## Observations

In the caller FDE 0x49e3700..0x49e5ab2, the block at 0x49e3d06
checks the available length and advances a slice. On the path through
0x49e3d27 it stores start, end and zero in three adjacent words and
calls 0x48099b0 at 0x49e3d4e. The complete callee FDE ends at 0x4809a91.

* At 0x48099bb..0x48099c9, a null start or start equal to end takes
  the length error. RSI is cleared before the call to 0x47d2d20.
  The descriptor at 0x6499748 resolves to 32 bytes at 0x458340,
  `struct CStaking with 26 elements`. The vtable at 0x64978f8
  has size 16, alignment 8 and method 0x5c4f180.
* At 0x48099f2, an all-ones third word branches to 0x4809a84.
  GOT slot 0x64df520 points to 0x1681da0. Location 0x649cef8
  refers to serde_core/src/de/value.rs, line 1096, column 17.
  The caller supplies zero, so this overflow branch is cold here.
* At 0x48099fd only one input byte is read. The code zero-extends it,
  stores it at rsp+72, and writes tag 1 at rsp+64. The object at
  0x649acb8 has size 0 and alignment 1. Its method at 0x4d9c5b0
  passes the 19 bytes `struct EpochTracker` at 0x916728 to a writer.
  The two display functions resolve through 0x64dfed0 to 0x5c4f380
  and directly to 0x57a6f70. The format at 0x44f07a gives
  `invalid type: {}, expected {}`. The call at 0x4809a5d goes to
  0x4892290. Two 16-byte loads copy its result to output+8.
  Both ordinary paths set output word zero to 2.

## Interpretation and comparison

The [probe](probe.rs) uses the first field and type shape from the
MIT state decoder study and field order from the [visitor
packet](../RE-008-node115-staking-state-field-visitors/). The inferred
first field is stakes, an EpochTracker. The bin branch in the pinned
rmp-serde 1.3.0 decode.rs passes a copied u8 sequence to the visitor.
No unsigned byte can deserialize as that record. Empty input reports
invalid length zero. Nonempty input reports an unexpected unsigned
integer regardless of the suffix. Tests compare the focused path with
rmp-serde decoding of bin8 for all 256 values alone and with two trailing
bytes, plus empty and truncated inputs. Only independent Rust runs.

Later fields are stand-ins. This probe is unsuitable for ordinary
maps and arrays. Error wraps the MessagePack error transparently.
Two additional consumers keep length and format arguments general.
The direct unwrapped trial produced 271 bytes with formatting inlined.
Accepting a byte as field zero instead produces 3,132 bytes.

### Single-crate control

[Raw comparison](comparison.json) records both 225-byte bodies, ten
RELA fields, the compiler section after placement, differing offsets,
CFI and the two instruction streams. One unmatched FDE, 150/225 raw
equal, 177/225 after placement, no masks. For each field the checker
uses its own object offset, addend -4 and observed target destination.
All ten target operands are checked independently. Of 48 instructions,
the LEA of rsp+96 into RDI appears at +156 in the object and +90
in the target. This shifts three fields by five bytes. Ignoring that
one instruction for diagnosis, the other 47 decoded operations have
the same order and operands after resolving RIP-relative addresses.
No instructions were moved in either byte comparison. The CIE matches
and FDE range and instructions agree excluding the header through the
initial PC and trailing zero padding. Neither FDE has an LSDA.

A separate ambiguity check scans all 112 same-size .text FDEs.
Skipping only the 40 object relocation bytes for this ranking gives
36 differences at 0x48099b0, 44 at 0x4814850 and 47 at 0x1802490.
No candidate equals the object outside its fields. The ranking supplies
no ownership or credit for the other starts.

### Placed comparison

The [census](census.py) splits the transparent Error adapter from
the same probe into failure.rs and builds an rlib. The invalid_length
method gets an inline hint. Both error constructions still make calls.
The resulting read_seq section has the LEA at +90 and matches 187/225
raw bytes. [Both builds](census.json) give the same section, relocations
and unwind records. After ten placements it matches 225/225 bytes with
no masks. The [placed body](bodies.bin) comes from the object. The CFI
comparison uses the same rule as for the single-crate control.

Each sites row records the matching object and target offsets, ELF
relocation type, symbol check and target VA. For every field P we write
S + A - P with the verified destination S and object addend A = -4.
Six PC32 fields address the two length objects, EpochTracker vtable,
Display shim, format and overflow location. Two PLT32 fields call
invalid_length and custom. Two GOTPCREL fields use the display and
panic slots. Every field is required. Changing any one addend, dropping
any relocation, shifting any destination or flipping a bit at any object
byte fails. Keeping invalid_length out of line across crates gives a
226-byte body with an indirect call. The 112-way ranking now finds
zero differences outside RELA here, then 18 and 21.

The checker follows the object length descriptor to its 32-byte
string and both 32-byte Expected vtables to their method relocations.
The unrelocated tables match the file bytes. The second method's 25
bytes match after placing its PC32 string reference at +14, including
the indirect tail jump. Its object string matches all 19 bytes at
0x916728. This connects the existing 0x4d9c5b0 comparison with the
caller. Only the CStaking specialization receives new staking credit.

### Same-build error paths

The [second experiment](edges.py) follows the relocation symbols from
this visitor, using the existing [locked harness](../RE-004-node115-fee-day-parent-owned-rmp/harness/Cargo.toml)
at reference c58ef323dd. It uses the same visitor source and compilation
flags. The transparent Error implements only custom and inherits the
default invalid_length. This build selects tikv-jemallocator 0.6.0,
takes the address of invalid_length as in [the fees pair comparison](../RE-004-fees-volume-pairs/),
and omits both additional exported functions. Only the new Rust
objects are inspected. The 225 raw visitor bytes are unchanged.

| FDE start | End exclusive | Raw equal | Placed | Object field offsets |
|---|---|---:|---:|---|
| 0x47d2d20 | 0x47d2d7d | 79 | 93 | 36, 58, 70, 80 |
| 0x4892290 | 0x489232a | 138 | 154 | 31, 50, 73, 150 |
| 0x57a6f70 | 0x57a6f80 | 16 | 16 | none |

[Raw sections, placements and CFI](edges.json) and [replay](edges.log).
No masks. The same S + A - P rule applies. The invalid_length PC32
format points to 31 bytes at 0x44a7ff. Its Display and custom symbols
are identical to those at visitor offsets 152 and 174. Four GOT fields
in custom reach format_inner, _rjem_malloc, memcpy and handle_error.
The first, second and fourth use RELATIVE slots. The third is a
GLOB_DAT import. The 157-byte rmp-serde custom specialization present
in the same build is a different symbol and fails the extent test.
The original cross-crate build with explicit length forwarding and
exported describe gave 101 and 157 bytes for the two error helpers.
The new build compares the complete 488 bytes across the four FDEs.
These shared helper results receive no separate registration.

The crate split is an experiment. Original crate boundaries and
Error identity remain unknown. The allocator implementation, imported
memcpy, deeper formatting calls, panic implementation, full caller and
linked layout remain open. No gate change. Next check the 0x49e3700
caller path against the actual 26-field state layout.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33, Capstone 5.0.7 and rustc 1.95.0. The [builder](verify.py) builds
serde and rmp-serde offline from the [existing lock](../RE-007-i3916-margin-table-u8-reject/Cargo.lock)
in a fresh Cargo home. It uses ThinLTO, 16 codegen units, opt-level 3,
overflow checks, inline threshold 225 and import limit 100. It requires
identical probe builds and rejects shifted, shortened and bad-displacement
controls. The failure rlib uses the same rustc, edition 2021, opt-level 3,
overflow checks, two LLVM threads and embedded bitcode. The [log](offline.log) contains stdout.

```sh
p=research/work-items/RE-008-staking-cstaking-bin-48099b0
python3 -B "$p/census.py" >work/48099b0.log
cmp work/48099b0.log "$p/offline.log"
python3 -B "$p/edges.py" >work/48099b0-edges.log
cmp work/48099b0-edges.log "$p/edges.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x49e3700 --stop-address=0x49e5ab2 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x48099b0 --stop-address=0x4809a91 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4d9c5b0 --stop-address=0x4d9c5c9 artifacts/node/115/hl-node
```
