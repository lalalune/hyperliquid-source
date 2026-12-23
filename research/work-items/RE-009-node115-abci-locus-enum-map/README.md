# RE-009 #3923 · One Perp descriptor shared by the Locus enum and map

ABCI, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
All addresses are ELF VAs, ends exclusive. The checker only reads the node as data.

## Findings

A single typed Rust build gives the following complete indexed .eh_frame FDEs.
The [enum census](../RE-002-node115-elf-root-enums/README.md) left the first
visitor open. The [map census](../RE-009-node115-whole-abci-proof/README.md)
already matched the second as layout 20. This build reproduces its unplaced
bytes and every edge using the same Perp type for both columns and the
enum's first variant. Each body has just one relocation-qualified match among
all FDEs of its length.

| Visitor | FDE record | Bytes | Raw equal | Fixed equal | Equal after placement | Same-size FDEs |
|---|---|---:|---:|---:|---:|---:|
| 0x3b82f10..0x3b83126 | 0x123f078 | 534 | 478 | 474/474 | 534 | 75 |
| 0x3c6aad0..0x3c6ae75 | 0x12470c8 | 933 | 874 | 873/873 | 933 | 27 |

At 0x4510ba5 the ordered-set visitor loads 0x648e448 for its 16-byte entries.
The enum loads the tag and computes the payload pointer at +8 before it
switches. Tags 0 through 3 use the two-entry helper at 0x41aed60, first
writing a word to the tag-numbered slot and then the tag to slot 4.
Tags 4 through 6 only write the tag, with the slot lookup and initialization
inlined. A missing slot gives error 2 at the point of access. An earlier
successful write remains. Excess slots are allowed.

The [named uaR evidence](../RE-009-node115-rmp-locus-uar-root/README.md)
supports the variant names used in [visitors.rs](visitors.rs). Seven compiler
PC32 entries bind 0x7b1cac..0x7b1cc8 to the seven observed tag stores.

| Tag | Inferred variant | Arm | Payload table |
|---:|---|---|---|
| 0 | Perp | 0x3b82f2c | 0x6474048 |
| 1 | Spot | 0x3b82fee | 0x6474070 |
| 2 | Token | 0x3b82fae | 0x6474020 |
| 3 | Pdi | 0x3b82fce | 0x6473fd0 |
| 4 | ActivateDexAbstraction | 0x3b82f4f | absent |
| 5 | ActivateUnifiedAccount | 0x3b83046 | absent |
| 6 | AllBoleTokens | 0x3b83096 | absent |

The second map in the optional pair under [Clearinghouse.moh](../RE-009-i11359-compact-locus-cls-full/README.md)
is at +32. At 0x44e80f1 its parent loads 0x648cf18. The visitor selects a
deque or a B-tree. It accumulates keys and values into distinct lists of
trait objects. Both use 0x6474048, loaded once at 0x3c6ac71. The count uses
the same 0x6473ff8 word descriptor as the enum's tag. The group helper at
0x41adc70 requires exactly three slots. An empty map still writes its count.
These names are inferences about storage and dispatch. Matching layouts and
writers alone cannot identify the source's type paths.

## Implementation and comparison

[Visitors](visitors.rs) adapts the repository's MIT [map](../RE-002-node115-elf-root-maps/maps.rs),
[enum](../RE-002-node115-elf-root-enums/enums.rs) and [group](../RE-002-node115-elf-root-groups/groups.rs)
models. Typed tuple structs forward to the u64 implementation in [root.rs](root.rs).
It writes into the buffered digest from the [scalar writer](../RE-009-node115-abci-low-root-writers/digest.rs).
The allocator bindings supply allocation roles in the analysis objects.
All executed tests use the ordinary test allocator. No captured program runs.

[Replay](replay.py) checks the linked target of every external branch and
RIP-relative operand. The only exclusions from the fixed comparison are the
30 four-byte PC32, PLT32 and GOTPCREL fields in the two original compiler
STT_FUNC bodies. It places them in memory using S+A-P, with the GOT cell
address for a GOT operand. Addresses come from the described #115 bindings.
They do not predict a new linker's layout. All non-padding CFI instructions,
CIE data after pointer normalization and LSDA bytes agree. The enum has
different trailing DW_CFA_nop padding. The exception personality symbol
remains unresolved against 0x5cad7b0.

The [compiler excerpts](bodies.bin) also retain two constructors, both
shared helpers, the 169-byte scalar writer at 0x14199b0 and eight six-byte
forwarders. Spot and Pdi call the same two native forwarders through distinct
tables. These checks add no duplicate code registrations. The seven genuine
dyn Visit tables in [tables.bin](tables.bin) originate at Rust coercions or
at visitor operands. The checker validates all 15 object R_X86_64_64 slots
against the #115 R_X86_64_RELATIVE words and their method destinations. The
file bytes compare directly, including zero placeholders. The switch in
the same file uses the placed compiler cells, with original bytes and
addends in [records.json](records.json). Total data is 308 bytes, 188
outside dynamic relocation words.

The same build gives different extents for B-tree next (496 vs 528), slot
drop (366 vs 316), map drop (39 vs 155), and scalar leaf creation (1399 vs
552). These bodies remain uncredited here. Their separately compiled
evidence is in [B-tree iterators](../RE-002-node115-wave20-mono-link/README.md),
[slot drops](../RE-009-i3923-abci-relocations-wave2-115/README.md),
[enum drops](../RE-002-node115-wave20-enum-link/README.md) and
[leaf creation](../RE-001-node115-abci-leaf-constructors/README.md).
There is no claim of whole-ELF identity, live checkpoint parity or a
component gate change.

## Reproduce from the checkout root

Use Linux x86-64, rustc 1.95.0, Python 3 and Capstone 5.0.7.
Direct rustc builds consume repository sources without Cargo or a network.

```sh
d=research/work-items/RE-009-node115-abci-locus-enum-map
python3 -B "$d/replay.py"
python3 -B -m unittest discover -s tests -p test_abci_locus_enum_map_115.py -v
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

[Offline output](offline.log) records the exact flags. Each replay builds
twice and checks all retained bytes and records. Symbol hash suffixes and
anonymous-label identities may vary by source path, so only the stored
symbol comparison normalizes them while preserving identity classes.
The checker also moves the Token write to slot 1 and observes a fixed-byte
difference at +172, swaps same-layout scalar tables, flips an opcode,
redirects each relocation and changes FDE lengths. [Rust tests](tests.rs)
check all tags, short and oversized branches, invalid node kinds, failure
ordering, stream reuse, a wrapped deque, an empty map and a multilevel tree.
The Python tests independently replay the recorded placements, corrupt
dynamic slots and check the two scoped shards. Use `--write` only to
regenerate the two binary files, records and shards.
