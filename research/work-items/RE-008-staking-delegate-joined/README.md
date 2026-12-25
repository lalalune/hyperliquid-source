# RE-008 #3928 · Both cleanup paths of TokenDelegate at 0x2c68bb0

Staking, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference main 21e3416e6a with the [ledger](../RE-008-staking-delegate-ledger/)
and [registration](../RE-008-staking-delegate-registration/) reconstructions.
Can one relocatable object account for the self-undelegation branch,
including the different cleanup code reached on each successful check?

## Evidence

All coordinates are ELF VAs. The caller drops the unused native check
error at 0x2c68bea via a PLT32 operand at +59 to 0x2c94f00. The call at
0x2c68d79 uses GOT slot 0x64e7e78 to 0x3c3a0b0. Registration drops its
unused missing-profile error at 0x3c3a204 via +341 to 0x3d08df0.
Each cleanup has an 842-byte FDE. Each references four tables with
156, 26, 36 and 7 cells starting at offsets 0, 624, 728 and 872.
The table bases are 0x60b06c and 0x7b89d8, respectively. All 450 PC32
cells resolve to instructions in the respective cleanup function.

The compiler emits **five different non-relocation bytes** between
these two equal-length cleanup functions. They all occur where the
argument for the I/O error is set up.

| Caller cleanup | Bytes | Registration cleanup | Bytes | Operand |
| --- | --- | --- | --- | --- |
| 0x2c9502b | 48 83 c7 18 | 0x3d08f1b | 48 8b 7f 18 | rdi+24 |
| 0x2c9507c | 48 83 c7 10 | 0x3d08f6c | 48 8b 7f 10 | rdi+16 |
| 0x2c950c0 | 49 8d 7e 08 | 0x3d08fb0 | 49 8b 7e 08 | r14+8 |

The left instructions pass an address to 0x2c96c90 (209 bytes).
The right instructions load the qword there for 0x3d09c10 (206 bytes).
The two 226-byte nested drops at 0x2ca2460 and 0x3d11500 have the
same raw compiler text and separate targets. The reader and ledger
search copies both resolve to 0x4555050, counted once.

## Implementation and comparison

The [earlier registration build](../RE-008-staking-delegate-registration/)
used an external drop contract. Here the reader and caller use the same
ledger rlib, Chrono NaiveDateTime, and 112-byte error model
from [the drop probe](../RE-001-i3925-vaults-error-drop/). The 112-byte
type has 16-byte alignment. E149 is the eagerly constructed error in
the reader. The base crate and drop probe keep their own Cargo.lock files.
build.sh extends the ledger full.sh flags with the locked Chrono rlib.
The caller uses the earlier split of identical ThinLTO bitcode across
two backend branch-folding settings. The reader is compiled separately
with ThinLTO. GNU ld -r combines unedited compiler objects for both,
the selector and calendar. This is an experiment with code generation.
The original crate boundaries and linker layout remain unknown.

Two fresh builds produced identical all.o files. In [offline.log](offline.log)
the columns after the first line give start, exclusive end, length,
raw equal positions, relocation count and placed text SHA-256.
[bodies.bin](bodies.bin) holds unmodified compiler text in that order.
The [records](records.json) give the fields and FDE checks. There are
23 distinct FDEs and 10,976 bytes, 10,402 equal before placement. All
10,364 positions outside the 153 four-byte PC32, PLT32 and GOTPCREL
fields agree. Each placement uses the destination and addend recorded
for that field. All 10,976 placed bytes agree. The selector and clock
comparisons reuse the registration verifier on this same object,
including its GOT, LazyLock, vtable, calendar tables and panic Locations.
CIE, CFI and LSDA comparisons allow only four extra trailing DW_CFA_nop
bytes on the caller, selector, deadline, two Chrono helpers and the
duplicate reader search. The lookup, ledger, registration, deadline
and both error drops now resolve to compiled definitions in all.o.

## Controls and limits

Exporting the address of the reader's I/O drop changes 206 to 209
bytes and switches the reader's 842-byte drop to the caller's raw
code. With both addresses exported, moving the reader into a separate
module shortens registration from 469 to 387 bytes. This is consistent
with an optimization of a private calling convention. The target alone
does not identify why the optimizer made that choice.
The verifier rejects both swapped drop references, first and last byte
corruptions in the four outer and I/O drops, and ten changes to table
relocation addends covering each subtable and both final cells.

No added windows or gate change. These comparisons improve linkage
for existing windows. The eight unresolved ledger helpers are recorded
under gaps, including 0x3cd7640 and 0x4221510. The error variants include
layout stand-ins. Dynamic dispatch, allocator and panic callees, the
fallback exemption selector, initializer and final ELF remain open.
Next compare the initializer feeding the selector used at 0x2c68da5.

## Reproduce

From repository root on Linux x86-64 with GNU ld 2.42, patch, rustc
and Cargo 1.95.0, Python 3.12, Capstone 5.0.7 and pyelftools 0.33.
Use fresh directories. Builds are offline. No target or compiled probe runs.

```sh
p=research/work-items/RE-008-staking-delegate-joined
r=research/work-items/RE-008-staking-delegate-registration
for d in joined115-a joined115-b; do
    bash "$r/build.sh" "$d"
    bash "$r/clock.sh" "$d"
    bash "$p/build.sh" "$d"
done
python3 -B "$r/verify.py" work/joined115-{a,b} >work/registration115.log
cmp "$r/offline.log" work/registration115.log
python3 -B "$p/verify.py" work/joined115-{a,b} >work/joined115.log
cmp "$p/offline.log" work/joined115.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
