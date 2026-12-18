# RE-001 #3929 · EVM MessagePack reader switches

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation lane, discovery on 3732abd46d. Can a single table be
repositioned for each pair of transaction readers with the same
inferred wire type and table length?

## Evidence

No. Across four pairs, 1,754 of 1,986 destinations differ after removing
both code and table placement. These counts refer to instruction offsets
within each reader. They do not establish different protocol behavior.

| Harness type | Data VAs | Consumer VAs | Different local offsets |
| --- | --- | --- | --- |
| TxEip2930Wire | 0x4daec8, 0x682140 | 0x1939560, 0x30b3750 | 441/495 |
| TxEip1559Wire | 0x58a384, 0x686804 | 0x1b80670, 0x30c2690 | 458/496 |
| TxEip4844Wire | 0x56a83c, 0x750930 | 0x1b11530, 0x336b5d0 | 440/498 |
| TxEip7702Wire | 0x5aecac, 0x680a34 | 0x1bf4160, 0x30acbc0 | 415/497 |

The EIP-7702 consumers are 12,862 and 12,898 bytes long. At offsets
167, 245, 2365, 2427 and 2514 both readers take the addresses of
subtables at offsets 0, 900, 972, 1944 and 1872, in that order.
The first entries of those subtables reach identical local offsets
184, 261, 2381, 2443 and 2530. But even the second word of the first
subtable differs. The bytes `77 84 64 01` at 0x5aecb0 give +12227
in the first reader. Bytes `6d f1 a2 02` at 0x680a38 give +12257
in the other. Comparing only the first destination at each base
would miss the difference.

TxLegacyWire at 0x68027c and SendToEvmData at 0x709afc complete
the ten EVM inputs totaling 19,832 bytes. The BytesVisitor at
0x6c7a0c and Header at 0x7226a8 contribute 2,940 vendored foundation
bytes. Names are inferred from the compiled harness. [Records](records.json)
include ELF VAs (also file offsets for .rodata), section lengths,
unlinked hashes, symbols and references as instruction offset,
subtable offset and raw LEA bytes. [Linked sections](linked.bin)
follow increasing VA.

## Implementation and controls

[Replay](evm.py) checks all 12 compiled functions against the original
[decoder bodies](../RE-011-alt-evm-decoders/bodies.bin). Ten registered
bodies use partial placements. For those the [pre-placement
records](../RE-011-i3918-evm-relocations-wave1-115/previous.json)
give the original offsets, extents and hashes.

The [comparator](../RE-001-node115-decoder-switch-rodata/tables.py)
requires whole post-ThinLTO symbols and matching registered FDEs.
The code comparison skips only zero four-byte object fields for
relocation kinds 2, 4, 9, 41 and 42. Every PC32 LEA to the input
must imply a single aligned section base. Each zero input word has
its own local PC32 relocation. Compute the consumer VA plus symbol
offset plus addend minus cell VA. Add the signed word to the latest
subtable base in data order, then subtract the consumer VA to compare
local instruction offsets.

All 5,693 words match without masks. Capstone and GNU objdump verify
the destinations. A single base per section would misdirect 2,993
entries. Both four-byte shifts fail for every section. Independent
bit flips at first, middle and last bytes are detected. Overlaps are
excluded. See [offline output](offline.log).

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, GNU binutils 2.42,
rustc 1.95.0 (59807616e, LLVM 22.1.2). From repository root with the
locked dependencies cached, use two fresh directories. The [build](build.sh)
keeps saved objects from both feature configurations of the existing
workspace in each target directory. It uses release ThinLTO, overflow
checks, v0 symbols and disabled target linking. No built or captured
executable runs.

```sh
p=research/work-items/RE-001-node115-evm-reader-switch-rodata
for out in work/evm-first work/evm-second; do
    bash "$p/build.sh" "$out"
    python3 -B "$p/evm.py" "$out" > "$out/replay"
    cmp "$p/offline.log" "$out/replay"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

Initial registration used `--discover --register` followed by
`make catalogue`. Default replay checks the recorded consumer set.
Only the local data sections at observed placements are covered.
External operands, helper identities, descriptors, unwind and
original layout generation remain open. No gate change.
Next compare the fee state readers at 0x19bdf20 and 0x4b34790.
