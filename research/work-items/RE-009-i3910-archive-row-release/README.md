# RE-009 #3910 · Archive row release at 0x57e3180

Storage, Linux x86-64 node #115, ELF virtual addresses. Target
artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 384836c2c7 plus the [system vector comparison](../RE-009-i3910-archive-system-drop/).
Static analysis. One rust-core dependency window. No gate change.

## Evidence

The [archive writer](../RE-009-i3910-archive-forward/) at 0x5828a30
calls 0x57e3180 on normal return at 0x5828eb9 and on unwind at
0x5828f68. The [asset route](../RE-004-event-route-115/) calls
0x51c4ee0 at 0x51fc5a3 and 0x51fc5bb after local processing. Its
0x51fc420 branch hands ownership to the archive forwarder. The two
release functions fit the same 992-byte BlockAndReceipts layout.

| Field | Writer call | Destination | Callback destination |
| --- | --- | --- | --- |
| Header bytes at +64 | 0x57e319e | indirect slot +32 | indirect slot +32 |
| Block body at +816 | 0x57e31a8 | 0x57db6f0 | 0x51b9ce0 |
| Receipts at +888 | 0x57e31b7 | 0x5b4c8f0 | 0x5b4c8f0 |
| System transactions at +912 | 0x57e31e5 | 0x5b4df60 | 0x5b4df60 |
| Precompile map at +936, tree iterator | 0x57e32ac | 0x5254400 | 0x5254400 |
| Map ring slices | 0x57e32cb and 0x57e32d6 | 0x57dcb00 | 0x57dcb00 |

At 0x57e3209 the map's first word is negated. Signed overflow selects
the tree, including the empty case at 0x57e3297. On the other path
0x57e32c1 scales the ring head by 56. An unwind from the first slice
still drops the second at 0x57e331f. At 0x57e33b8, 0x57e33c4 and
0x57e33d3 the unwind path calls complete field drops. All three
destinations differ between writer and callback.

## Comparison

The MIT [row probe](../RE-011-evm-archive-row-drop-230e6e0/) retained
two compiler specializations. Its 555-byte result binds a different
poll. The 620-byte local function excluded there matches the complete
FDEs here. The model uses Entries to separate element destruction
from deallocation. Original type names and the exact wrapper remain
unknown. The [independent Vec rebuild](../RE-009-i3910-archive-system-drop/)
matches the actual 431-byte callee at 0x5b4df60.

| ELF extent | FDE | Raw | Outside RELA | LSDA |
| --- | --- | --- | --- | --- |
| 0x57e3180..0x57e33ec | 0x137a9c8 | 550/620 | 532/532 | 80 bytes at 0x3cf7d8 |
| 0x51c4ee0..0x51c514c | 0x132d008 | 542/620 | 532/532 | 80 bytes at 0x394f28 |

[census.py](census.py) checks the STT_FUNC, all 13 PLT32 and nine
GOTPCREL fields of width four and addend −4, then applies S + A − P.
All 620 bytes agree in each placement. Child addresses are observed
bindings. The CIE at 0x103d604 agrees after resolving the personality
slot, and the CFI and exception bytes agree. The registered body
remains unplaced. Only the writer gets a row. The callback copy,
previous 555-byte function and helper comparisons get no extra credit.

The mask finds exactly these two indexed FDEs. The 620-byte function
at 0x3fbb420 differs at offsets 13, 16, 20, 23 and 24 before the
first relocation. It takes its row from rsi instead of rdi. Swapping
block drop callees, shifting each individual destination, truncating,
shifting the starting address and flipping one bit at each byte fail.
[census.json](census.json) preserves raw data, symbols, direct edges,
source fields, CFI and LSDA. See [offline.log](offline.log) for counts.

Nine of twelve distinct children match outside relocations in this
build. The block body is 446 versus 429 at 0x57db6f0, the receipt
walker 161 versus 407 at 0x5b4c8f0 and the system walker 221 versus
431 at 0x5b4df60. The independent archive crate emits the 431-byte
system vector and the 407-byte receipt walker in the same object.
Three Vec<ReceiptWire> wrappers reference that walker. Its +0x17a
relocation identifies the 239-byte ReceiptWire cleanup at 0x5b1bfc0,
whose +0xbd relocation identifies the log release at 0x5b1cfa0.
The walker and receipt compare at 388/407 and 222/239 raw, 383/383
and 215/215 outside RELA. Placement and 44 and 32 LSDA bytes agree.
That build also supplies both block body drops. The 429-byte copy at
0x57db6f0 matches 393 raw and all 377 outside its fields. The 446-byte
copy at 0x51b9ce0 matches 398 raw and all 394 outside its fields.
Six emitted copies of the latter agree on object bytes and LSDA.
The shorter body calls 0x57e5030 on unwind for the optional field.
Both release transactions via 0x5b11010. In combination the two
builds cover all twelve direct children outside relocations. This
does not give a single linked build. No helper is counted twice.
## Payload dispatch candidates

The header at 0x57e319e and the log payloads at 0x5b4c996,
0x5b4ca13 and 0x5b4e00b all call through +32. The archive build's
bytes 1.11.1 objects provide four candidate five-pointer tables.
The checks pair each 40-byte object with its file backing and bind
all twenty ABS64 references in method order to target RELATIVE
addends. Zero-filled backing alone cannot distinguish them.

| Candidate | Table | Drop at +32 |
| --- | --- | --- |
| Shared | 0x6404008 | 0x161bc50 |
| Promotable even | 0x64040e8 | 0x161c4c0 |
| Promotable odd | 0x64040c0 | 0x161c3f0 |
| Static example | 0x64bc5a8 | 0x5b325c0 |

The two promotable tables share the uniqueness test. The 19 distinct
methods span 1,966 FDE bytes. They match 1,660 raw and all 1,650
outside 79 four-byte object relocations. No method or data credit.
See the [clone paths](../RE-002-node115-rust-bytes-storage-references/)
and [table study](../RE-010-i3924-action-dispatch-ownership-payload-table-closure/).
Static tables have multiple copies. These comparisons establish
compatible dispatch layouts only. Which vtable a given row carries,
transitive child placements and full storage ownership remain open.
Next trace header and receipt construction to the table loads.

## Reproduce

Run at the repository root on Linux x86-64 with rustc 1.95.0
(59807616e), LLVM 22.1.2, GNU binutils 2.42, Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33 and cached locked dependencies.
[build.sh](build.sh) stages the existing row harness in work,
retaining its release profile, eight codegen units, ThinLTO and
LLVM cold call threshold 80. No compiled program is executed.

```sh
set -eu
p=research/work-items/RE-009-i3910-archive-row-release
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in a b; do
    bash "$p/build.sh" work/row84$i
    bash research/work-items/RE-009-i3910-archive-system-drop/build.sh work/sysvec12-${i}84
    python3 -B "$p/census.py" work/row84$i work/sysvec12-${i}84 >work/row84$i.replay
    cmp "$p/offline.log" work/row84$i.replay
done
```

Initial capture added --write, then --register and make catalogue.
