# RE-010 #3919 | What do both exchange release calls do with a converted record?

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Exchange allocation, reference 590656ab3e399b9dacc867191af66214f9e4e70e.
Static comparison of five complete FDEs and five signed-offset tables.
All are classified as rust-core because the consuming wrappers compile
entirely to drop glue. No gate change. All addresses are ELF VAs with
exclusive ends.

## Evidence

The [tag-4 path](../RE-010-node115-twap-tag4-cleanup/README.md) left
other cases open. Both release bodies take the record from RSI. Neither
reads the incoming RDI. For all their arms, a Rust function that takes
ownership and returns unit with an empty body reproduces the instructions
outside the relocation fields. This supports release of the converted
record. It does not exclude effects of earlier calls in either flusher.

| Caller site | Callee range | Table | Element stride | Raw | Outside 20 fields | Placed |
| --- | --- | --- | --- | --- | --- | --- |
| 0x2c31c2b | 0x242b530..0x242b9dd | 0x5ecb18 | 648 | 1127 | 1117/1117 | 1197/1197 |
| 0x2c31ab0 | 0x2429fd0..0x242a47d | 0x5ecaf8 | 632 | 1128 | 1117/1117 | 1197/1197 |
| 0x241a2b9 | 0x2429210..0x24296cd | 0x5ecadc | 632 | 1142 | 1133/1133 | 1213/1213 |
| 0x241ae83 | 0x282bee0..0x282c39d | 0x5f6030 | 648 | 1133 | 1133/1133 | 1213/1213 |
| 0x2419bac | 0x282c3a0..0x282c85d | 0x5f604c | 632 | 1133 | 1133/1133 | 1213/1213 |

The first three functions take the record in RDI. At each entry the first
qword is reduced by two. Underflow selects the final table slot, and an
unsigned result above the last index branches to the map/deque cleanup.
The following offsets are relative to the function start. They follow
from all 37 signed dwords, using each table's base as the origin.

| First qword | Eight slots | Seven slots | Observed route |
| --- | --- | --- | --- |
| 0 or 1 | +0x160 | +0x22f | Two inline sides from the unshifted record |
| 2 | +0x42f | +0x43f | Return |
| 3 | +0x208 | +0x3b | Nested node and optional rows with unwind cleanup |
| 4 | +0xe3 | +0x13c | Byte buffers at +0x18 and +0x80 |
| 5 | +0x11a | +0x173 | Loop over vector, then release storage |
| 6 | +0x3b | +0x94 | Two inline sides shifted by eight bytes |
| 7 | +0x261 | +0x215 | Tail transfer to event destructor |
| 8 | +0x3b | +0x22f | Second shifted arm only in the eight-slot layout |
| 9 | +0x160 | default | Last slot in the eight-slot layout |
| 10 or larger | default | default | Map or deque cleanup on valid inputs |

The offsets describe dispatch, without assuming that arbitrary qword
values form valid Rust objects. The two routes differ at 22 bytes in each
of the matched width pairs. The first element in tag 5 advances by 648
or 632 and the capacity multiplier follows it. The two inline sides use
different offsets as well. A two-case optional String model produced
NEG/JO/JAE at the second byte buffer. Giving the owned string two empty
alternatives reproduces TEST/JS/JE. The actual nominal type is unresolved.

## Implementation and comparison

The MIT probe extends the [record pair](../RE-010-i3919-exchange-record-pair/README.md)
with optional nested sides and an inline variant for single entries.
The cfg extra_case retains the second shifted arm, while release_record
passes the seven-slot layout by value with an opaque leading argument.
Each is a separate build. DELTA is 0 or 8. There are no patched instruction
bytes. The two 632-byte seven-slot objects differ only at +16 and +19,
where the register supplying the pointer changes. Their actual call sites,
helper addresses and table placements are distinct. Each of the five
patterns is unique over same-size target FDEs outside the 20 operands.

Each comparison uses the complete STT_FUNC from two clean builds.
census.json records the raw target, offsets into bodies.bin, all four-byte
PC32, PLT32 and GOTPCREL fields and observed S-P-4 bindings. Table PC32
fields use the compiler's own addends. The checker rejects truncated and
extended code, every single-byte low-bit mutation in code and tables,
and symbol or addend changes. The 32-byte CIE and 28-byte LSDA match after
placement. The three drop FDEs place exactly at 136 bytes. The consuming
objects have four trailing CFI no-ops beyond 136 bytes and a different
length field. The original records are preserved.

The primary build's callees are **not** a matched link. Each entry helper
is 185 vs 175 bytes, the node is 196 vs 297, and the event is 239 vs 238.
The 938-byte cursor differs at 798 raw bytes. The 30-byte optional-vector
drop differs at four. Their full raw comparisons remain in the archive.
For separate placement checks, the checker reads earlier independent
objects, verifies their hashes, and rebinds their operands at all nine
observed helper addresses, with no new coverage for those bodies.

* [Flush cleanup](../RE-010-i3919-exchange-flush-cleanup/README.md)
  supplies the node at 0x2437740 and 0x277fc00 and optional rows at
  0x243a3f0 and 0x2783a50. Node recursion reaches 0x230af10.
* [Event append](../RE-010-i3919-exchange-event-append/README.md)
  supplies 0x24388c0 and 0x27815f0.
* The record pair supplies 0x23023a0, 0x23007c0 and its two-CGU cursor
  control at 0x24432e0. The shared allocator slot 0x64df4a0 resolves
  to 0x635de30. Exception resumption uses 0x63f0a50.

## Reproduce

From repository root on Linux x86-64, Python 3.12.3, pyelftools 0.33,
rustc 1.95.0 (59807616e, LLVM 22.1.2). The checker runs cargo +1.95.0
rustc -j 4 --quiet --release --offline --locked -p exch --lib with
-Csave-temps and the cfg selection above, in temporary directories.
The probe uses ThinLTO, 16 CGUs, opt-level 3, overflow checks and
RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all".
Only object files and the captured ELF are read. No execution.

    p=research/work-items/RE-010-i3919-exchange-flush-records
    python3 "$p/census.py" >work/flush-records.log
    cmp "$p/offline.log" work/flush-records.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    objdump -d -Mintel --start-address=0x282bee0 --stop-address=0x282c85d artifacts/node/115/hl-node

The original source names and module boundaries, common build graph,
runtime helper closure, global layout, vtables and complete exchange
denominator remain open. Next compare the two participant clone calls
0x296cfa0 and 0x296d3c0 before record conversion.
