# RE-001 #3929 · Which vectors drop a tree or a ring inside each 56-byte row?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation, rust-alloc. Two empty-attribution S3 FDEs. All addresses are ELF VAs.

## Evidence

| .text extent | Reader call | Constructor call | Unwind tuple | LSDA |
| --- | --- | --- | --- | --- |
| 0x5b4e320..0x5b4e454 | 0x5976aac | 0x4db170b | 0x5b18280 | 0x3f641c |
| 0x5b507f0..0x5b50924 | 0x5972c6c | 0x4db467b | 0x5b172b0 | 0x3f6bdc |

The reader FDEs starting at 0x5976790 and 0x5972950 both load User
from 0x45a0ec and call 0x479cce0. Each reserves up to 0x4924 rows
of 56 bytes and references the duplicate key error. The constructor
edges go to 0x4db1680 and 0x4db45f0 respectively. Each constructor
calls the same vector cleanup as its reader. This supports the
inference of a sequence of user-keyed rows with nested map values.

Both cleanup functions load length from +16 and the element pointer
from +8. They step by 56, testing the word at row offset +24. The
nonzero ring capacity becomes a byte count via a shift by five and
a multiplication by three. The other storage arm drains a tree via
0x51e11e0. Exception cleanup calls the corresponding tuple destructor
above. This is consistent with Vec drop for a 20-byte key, padding,
and a 32-byte L1Map with 96-byte inner rows. The probe uses the
repository's L1Map and two distinct 88-byte stand-ins for values after
an eight-byte key. Left and Right label the two chains arbitrarily.
The nominal key and value types and the fields in each row remain open.

## Results and limits

Each compiler section is 308 bytes with 291 raw equal and 288/288
equal outside five four-byte RELA fields. The two sections are
identical before linking, from distinct symbols. [records.json](records.json)
records the hashes, offsets, symbols, kinds, -4 addends, destinations and
raw differences. Both GOTPCREL slots resolve through RELATIVE entries.
The three PLT32 operands reach the iterator, the row cleanup and
_Unwind_Resume. The checker resolves the last symbol via .rela.plt.
Both 28-byte exception tables agree directly. Changing a low bit at
each byte of each function or table, truncating a body or exchanging
the two sets of destinations fails. Only the two separate FDEs count.

The 171-byte tuple children agree independently outside two operands
each, including the shared iterator destination, consistent with
[nested drops](../RE-002-node115-l1map-nested-drops/README.md).
The local 938-byte iterator differs. The replay checks the existing
[linked iterator](../RE-002-node115-wave20-mono-link/linked-comparison.json)
against the complete target extent. No new helper credit. The reader
probe produced 980 versus 976 bytes, with a zero immediate where the
node stored a register on the empty path. Reader and constructor
identity, CFI, library internals and whole-ELF identity remain open.
No gate changes.

## Reproduction

Linux x86-64, Python 3.12, pyelftools, Capstone and rustc 1.95.0.
[build.sh](build.sh) uses the locked jemallocator build, 16 codegen
units and ThinLTO. In the exploratory build an import limit of 90
inlined tree cleanup and produced 918 bytes. A limit of 65 retained
the external iterator edge. These are probe settings. The captured
node and probes were never executed. Initial capture uses --record,
then --register and make catalogue.

```sh
set -eu
p=research/work-items/RE-001-node115-nested-row-vec-drop
(cd "$p" && sha256sum -c MANIFEST.sha256)
for out in work/nested-vec-a work/nested-vec-b; do
    python3 -B "$p/replay.py" --check "$out" >"$out.log"
    diff -u "$p/offline.log" "$out.log"
done
objdump -d -Mintel --start-address=0x5b4e320 --stop-address=0x5b4e454 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5b507f0 --stop-address=0x5b50924 artifacts/node/115/hl-node
```

Next compare the reader value paths via 0x49d1830 and 0x4b5f410.
