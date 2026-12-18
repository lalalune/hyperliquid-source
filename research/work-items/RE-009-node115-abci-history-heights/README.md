# RE-009 #3923 · Direct history iteration in both live vote handlers

ABCI, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 69bba5c980 plus the [live lookup packet](../RE-009-node115-abci-live-prior/README.md).
Static only. The [previous history collector](../RE-009-i3923-abci-rebuild-history-collector/README.md)
matched the collector instructions but called a five-byte bridge to a
500-byte tree iterator. This experiment removes that extra call boundary,
checks the second collector and follows reserve into allocation growth.

## Evidence

Both calls below come from 6,121-byte FDEs. All addresses are ELF VAs,
with exclusive ends. At caller +0x16b4 the last word of the input is
set to 10. At +0x16c5 RSI takes the address of the iterator at RSP +0xa0.
The word at +0xe8 is therefore at iterator offset 72. At +0x16e1 the
capacity is multiplied by eight before release. The collector copies
addresses, so the resulting vector borrows the original height keys.

| Handler | Call | Collector |
|---|---|---|
| 0x28b2f10 | 0x28b45dd | 0x2376960..0x2376ca2 |
| 0x28aeac0 | 0x28b018d | 0x2366e20..0x2367162 |

The [probe](probe.rs) projects the first word from each 80-byte row,
takes a bounded prefix and collects references. The nine remaining
words are layout stand-ins. Tree and split ring branches share the
projection. A separate use of tree next and vector reserve keeps both
visible to ThinLTO. The comparison follows the compiler symbols from
the actual collect call. The independent step function is never accepted
in place of the emitted tree iterator. The allocator adapter extends the
MIT program-label probe with reallocation selected using the new size.
An initial adapter without the override emitted a 349-byte grow helper.

## Implementation and comparison

| Complete FDE | Role | Raw equal | Equal outside RELA |
|---|---|---:|---:|
| 0x2376960, 0x2366e20 | Take collector, each | 804/834 | 802/802 |
| 0x23874c0 | BTreeMap iterator next | 516/532 | 516/516 |
| 0x231e050 | RawVec reserve | 130/142 | 130/130 |
| 0x231dc90 | RawVec finish_grow | 217/233 | 217/217 |

[bodies.bin](bodies.bin) holds unmodified STT_FUNCs, including the calling
probe for reference. [census.json](census.json) records both links at
+0x65 and +0x234 directly to the tree symbol, the reserve link at +0x2c8,
and reserve's +0x60 link to finish_grow. All 27 external operand fields
are four-byte PC32, PLT32 or GOTPCREL displacements with addend -4.
Only those fields are masked. Every destination is checked, including the
tree's two navigate.rs locations (534:47 and 161:36), allocator slots
and unwind PLT. CIE, CFA instructions and LSDA agree. Raw CFA tails
retain four extra DW_CFA_nop padding bytes in the collector and tree
objects. The verifier compares the programs after removing that terminal
padding and checks personality symbol rust_eh_personality versus VA
0x5cad7b0. Cleanup offsets are 796 and 530 respectively. No vtable
references occur in these five functions.

## Digest collector control

The earlier live prior lookup build matched the 840-byte digest collector
but produced a 522-byte tree step. A second specialization of this probe
uses a 32-byte key and 64-byte value, copies the keys, and omits Take.
Five codegen units instead of three yield the **same raw collector
body and RELA fields** as the live lookup packet, now with a matching
554-byte iterator. The earlier negative result remains in that packet.
This separate build does not imply a single linked image.

[digest-bodies.bin](digest-bodies.bin) and [digest-census.json](digest-census.json)
show the two calls from 0x2baff80 and 0x2bafce0 to 0x236ff70 and 0x236e750.
Each collector matches 810/840 raw positions and 808/808 outside RELA.
Both step calls target 0x238d1b0 (538/554 raw and 538/538 outside RELA).
Each specialization uses the same reserve and grow destinations, with
the same results in the table above. The 27 digest-profile destinations
are checked separately. Cleanup offsets are 802 and 552. The digest
CFA records agree without padding removal. No additional windows are
claimed for the digest profile or shared helpers.

## Controls and limits

Two builds per specialization must reproduce symbols, code, fields and frame records. Replay
allows compiler symbol disambiguators to vary across paths, preserving
their equality classes. Opcode changes fail byte comparison, displacement
changes fail independent edge checks, and removing either cleanup table
fails unwind comparison. Debug and optimized Rust tests check key address
identity across zero, singleton, wrapped and tree inputs, including
counts 9, 10, 11 and usize::MAX. The tests use the system allocator.

Only 0x2376960 is proposed for rust-alloc credit under abci. Its twin
and the three previously registered helpers receive no additional credit.
Allocator implementations, panic and unwind runtime bodies, full vote
handlers and final link placement remain open. No gate request. Next
trace how the handlers construct the two iterator variants at the call.

## Reproduce

Run from repository root with Linux x86-64 Rust 1.95.0, Python 3.12 and
Capstone 5.0.7. The [offline log](offline.log) includes exact compiler
options and input and output hashes. No downloads or Cargo dependencies.
Only synthetic Rust tests execute. The build-only cdylib retains unresolved
allocator imports. Regenerate the comparison with `bash "$d/run.sh" --write`
and registration with `bash "$d/register.sh"` then `make catalogue`.

```sh
d=research/work-items/RE-009-node115-abci-history-heights
bash "$d/run.sh"
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_byte_window_overlaps tests.test_byte_windows_io
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```
