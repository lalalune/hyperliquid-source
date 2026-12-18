# RE-001 #3929 · Two Nibbles reference formatters

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation allocation, dependency rust-core. Base 25197b1045. Can the two
reference Debug methods identified by [the dispatch packet](../RE-001-i11362-w11n17-erased-table-bindings/)
be rebuilt as complete compiler symbols? Both rows in the S3 residual ledger
have empty attribution. All addresses below are ELF VAs and ends are exclusive.

## Evidence

The earlier packet at 7d2d7ed076 records the disassembly, forwarding thunks
and producers. This replay independently checks each inner table's raw four
words (0, 8, 8, 0), RELATIVE relocation at +24 and decoded FDE extent.

| Forwarder | Method slot | FDE | Bytes | Raw equal | Equal outside fields |
| --- | --- | --- | ---: | ---: | ---: |
| 0x5bd4a90 | 0x64be768 | [0x5bd6b90, 0x5bd6ccf) | 319 | 304 | 303/303 |
| 0x5bd4b30 | 0x64be808 | [0x5bd6cd0, 0x5bd6e12) | 322 | 307 | 306/306 |

The one-load prefix 4c 8b 1f becomes 48 8b 07 4c 8b 18 for two loads.
These distinct prefixes and the complete size checks distinguish the two
methods. A zero count selects the 11-byte empty string through writer
slot +24. Nonzero counts use four limbs and a comparison against 33 for
the half shift, with the count also supplying the formatting width. The
licensed implementation limits counts to 64. Behavior beyond that domain
is unresolved.

## Implementation and comparison

The MIT Rust probe takes the two Debug function pointers directly. The
symbols are core implementations for references with inlined nybbles
0.4.9 formatting. This is a compatible instantiation with ruint 1.20.0,
not proof of the original lock or of the target symbol names.
[refs.bin](refs.bin) concatenates unplaced compiler sections. Each full
symbol matches outside four 4-byte compiler fields with addend -4.
[records.json](records.json) preserves section offsets, hashes, masks,
literal bytes, original differences and destinations. Both PC32 data
references (0x940dab format, 0x940da0 empty) agree byte for byte.
The third PC32 names LowerHex at 0x5bd39f0. GOTPCREL targets 0x64df6f0,
whose RELATIVE addend is 0x1680500 (core::fmt::write).

The same build yields a 428-byte LowerHex with 399 raw bytes equal and
396/396 equal outside its eight fields. That previously registered helper
earns no new credit. Its destinations, dynamic writer dispatch, original
compiler flags, linked placement, CFI and whole-image identity remain
open. No gate change. Next check the writer implementations reachable
through the empty branch.

## Reproduce

Linux AMD64, cargo and rustc 1.95.0, ThinLTO with overflow checks,
Python 3.12.3 and pyelftools 0.33. Use cached locked dependencies or
cargo +1.95.0 fetch --locked with this manifest. From the repository root,

```sh
p=research/work-items/RE-001-node115-nybbles-ref-debug
for d in i4a i4b; do
    python3 -B "$p/verify.py" --check "work/$d" > "work/$d.log"
    diff -u "$p/offline.log" "work/$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Generation uses --record then --register in place of --check, followed
by make catalogue. [offline.log](offline.log) records the static comparison
and 12 rejected mutations, one opcode flip, one truncation and four changed
destinations per body. No captured code or probe executable runs.
