# RE-001 #3906 · Can one 208-byte row layout explain the constructor and its cleanup?

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 59fa9f54a0. One L1Map constructor at 0x4dac840. No gate change.

## Observations

The mapped inventory bracketed the .text FDE [0x4dac840,0x4daca71),
file [0x4dab840,0x4daba71). The replay confirms E8 calls at 0x5990b75,
0x59a4a29 and 0x59cd161 by decoding from each caller's FDE start.
The middle caller is the differing-callee visitor at 0x59a47c0.
Caller enumeration is partial.

The duplicate test at 0x4dac889..0x4dac8bf combines 16-byte and
four-byte comparisons 208 bytes apart. On equality, the function
stores 0x8000000000000001 and calls 0x5b242d0 at 0x4dac8f0, advancing
by 0xd0. The distinct path compares the count against 64 at 0x4dac8fd
and selects 0x516fd80 or 0x580bd60.

The row cleanup at 0x5b242d0 frees two byte buffers with capacities
at +56 and +80. At 0x5b24304 it distinguishes a nested map via the
niche at +104. One branch calls 0x524fc70 with row+112, the other
scales capacity by 72. The tag at row+24 gates disposal of the
tree at +32. Values below two skip it. Otherwise a loop at
0x5b243a0 calls 0x51dc470 until the result is empty. An unwind
from the map path instead reaches the call to 0x5242510.

## Inference and implementation

The RE-008-node115-vendored-p02-decoders harness identifies the row
drop and BTreeMap constructor as Address and Vault instances.
[rows.rs](rows.rs) uses that packet's trackers.rs layout, the
alt-l1map-insert map and the independent alt-l1map-bulk constructor.
The observed order fits two strings, a nested map with 72-byte rows
and a relationship enum owning a child-address set for its third
variant. Scalar fields, the 48-byte inner value and domain names
remain layout assumptions. No vault accounting behavior is inferred.

Two clean rustc 1.95.0 builds give 512/561 raw and 505/505 outside
14 four-byte PLT32 and GOTPCREL operands. The replay validates zero
source fields, -4 addends, symbol roles, opcodes and resolved operands.
It checks slot addends, imports, resume stub, CIE and FDE instructions
allowing trailing zero padding, and 60 root LSDA bytes. The 270-byte
cleanup matches 243 bytes raw, all 238 outside eight fields and 32
LSDA bytes. Omitting the BTreeSet iterator drop reference leaves the
constructor identical while shortening the row destructor to 162 bytes.
Thus constructor agreement alone misses the cleanup difference.

Sixteen helper FDEs qualify including the deque cleanup and insertion
sort. The row drops 0x5b242d0 and 0x57e3f70 share one body and the
three vector drops share another. The 561-byte control at 0x2da9330
has seven changed operands including both calls to 0x2310430.
The comparator rejects that control with the primary destinations,
as well as truncation, extension and a bit flip at every byte
position of each qualified function.

## Comparison with the registered copy

At c6f0aa41fc the #11355 entry for 0x4dac840 reuses 0x3cb53f0.
The independent build gives the same constructor body hash and field
positions. This packet checks the calls that the copy analysis marked
as different. The table lists operand offsets from the constructor
start and the raw comparison for each destination in this build.

| Offset | Earlier callee | Callee at 0x4dac840 | Raw bytes |
| --- | --- | --- | --- |
| +0xb1 | 0x3d93b70 | 0x5b242d0 | 243/270 |
| +0xec | 0x3893770 | 0x516fd80 | 357/401 |
| +0x1be | 0x3d14800 | 0x4dfd560 | 172/194 |
| +0x1d3 | 0x3cf0320 | 0x4de8b30 | 77/92 |
| +0x200 | 0x3d93b70 | 0x5b242d0 | 243/270 |

The [cross-check](../RE-001-node115-l1map-address-nonce/differing.py)
decodes these direct calls in both bodies and requires the local
relocation symbol to name the compared helper. It uses the offsets
from `differing_fields` in
[the copy evidence](../RE-001-node115-exact-copy-registration/differing.json).
Other pairs with different addresses can have equivalent referents.
No new coverage is claimed.

## Reproduce

Run from the repository root with x86-64 Linux, Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33 and rustc 1.95.0. [offline.log](offline.log)
includes exact commands for ThinLTO, 16 codegen units, opt-level 3,
overflow checks and the composite-rows allocator driver. Only the
independent Rust tests execute. They cover field offsets, all three
relationship cases, duplicate rejection and lengths 0, 1, 2, 20, 21,
64 and 65. [census.json](census.json) records full hashes, operands
and unwind bytes.

```sh
p=research/work-items/RE-001-node115-l1map-vault-rows
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py"
python3 -B research/work-items/RE-001-node115-l1map-address-nonce/differing.py
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Regenerate the comparison with census.py --write.

## Remaining gaps

Equal-length helpers 0x524fc70 (811/849 raw), 0x51dc470 (145/938)
and 0x59563c0 (215/270) remain unqualified. Unequal source/target
extents include 0x5963650 (252/233), 0x4ccdb60 (4629/3119) and both
long sorts (238/258). Next isolate the inner map drop in a separate
codegen unit and compare the iterator cleanup at 0x59563c0. Transitive
calls, allocator internals, remaining data and vtables, final placement
and whole-ELF identity remain open.
