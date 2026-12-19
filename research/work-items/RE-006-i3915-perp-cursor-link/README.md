# RE-006 #3915 · Perp cursor lookup and the ExL operation

Orderbook, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 8fd44d014f. Three existing relocation-qualified windows.
All coordinates below use ELF VAs with exclusive ends.

| Target FDE | Caller + offset | Raw equal | RELA count | Placed equal |
|---|---|---:|---:|---:|
| 0x55e9dd0..0x55e9ef3 | 0x5573810 + 0x2a | 252 | 12 | 291 |
| 0x55e9f00..0x55ea023 | 0x55739e0 + 0x2a | 252 | 12 | 291 |
| 0x559cb10..0x559cd59 | 0x54cfa90 + 0x1b41 | 531 | 17 | 585 |

## Observations

The two cursor routines differ even before relocation. At +0x27/+0x44
they read count and pointer at +0x4640/+0x4638 and +0x3ad0/+0x3ac8
respectively. The unsigned high product by 0x346dc5d63886594b followed
by a right shift of 11 computes division by 10,000 over the full u64
domain. The multiplier times 10,000 exceeds 2^75 by 432. For every u64 x,
432x is below 2^75, so the excess contributes less than 1/10,000 to the
quotient before flooring. Subtraction of the quotient times 10,000 gives
the local index. The dex stride is 512 and the book stride is 288.
Unsigned bounds failures take distinct paths. Missing dex constructs
0x156 and reaches the Result diagnostic. Missing book uses Option unwrap.

The [original independent model](../RE-006-node115-orderbook-fde-rebuild/README.md)
puts both unwraps in one macro span. Moving the local lookup to get_book
emits different Location sections. The binary locations resolve to
l1/src/books.rs line 19 column 47 and l1/src/dex_registry/perp_dex.rs
line 34 column 33. The latter's error vtable at 0x6484140 has drop
0x42320d0, size 112, alignment 16 and a method at 0x46ef6d0. Local
relocations identify that slot as Debug formatting in the model.
The target implementation of the method is unverified.

The operation calls the book at +0x127 and the flush at +0x14b.
An independent pair of calls at 0x54cfa90 +0x1db8/+0x1de8 gives
0x58ef750 and 0x593b2f0. The cursor caller 0x5573810 +0xe2 also
reaches that flush. Both 0x58ef750 and the sibling 0x58f1c20 span
9,423 bytes and 1,780 instructions. At +0x1bd and +0x1312 the former
checks a count at +0x1340, the latter at +0x7d0. The corresponding
pointers at +0x1d2 and +0x1320 use +0x1338 and +0x7c8. The observed
byte read at +0xdb4 moves by the same 0xb70. Calls at +0x1922 and
+0x2095 reach distinct pairs recorded in records.json. This supports
the ExL pairing independently of the equal lengths.

The earlier model used a 712-byte placeholder for
the pending vector. Both cleanup functions (0x56238f0 and 0x5947b60)
multiply by 696 at +0x42 and +0xa2 and drop through 0x5b0cb20.
The [receiving journal](../RE-006-i3915-journal-tags/README.md)
advances by 696 at +0x391. The probe uses the existing 696-byte
SpotEv2b8 as a distinct layout placeholder in the perp_op module.
Its name has no business meaning here. This correction preserves all
three original raw hashes, showing that body equality alone cannot
establish the element type. The two helper VAs remain distinct.

## Reproduction and limits

From the repository root on x86-64 Linux with util-linux taskset, rustc
1.95.0, Capstone and pyelftools, run

    p=research/work-items/RE-006-i3915-perp-cursor-link
    python3 "$p/verify.py" >work/perp-cursor-link.log
    diff -u "$p/offline.log" work/perp-cursor-link.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

[verify.py](verify.py) adapts the earlier MIT lib_pie.rs and stubs.rs
in two isolated temporary directories below work/. It pins the input
hashes, applies the two source changes above and records the derived
digest. Exact invocations are in compile_all. The 256 codegen units
match the original module partition. CPU affinity is limited to three
cores. An exploratory three-unit build produced 365-byte cursors.
The inherited unused import warning in perp_cancel is benign. There is
no Cargo graph and no execution of the objects or target. The two builds
must reproduce all three function sections, relocation tuples and
exception bytes. Tool versions and results are in [offline.log](offline.log).
Use `--write` to regenerate records.json, raw.bin and placed.bin, then
`--register` to apply the three substitutions via byte_windows_io and
`make catalogue` to refresh generated files.

All 41 fields are four-byte signed S+A-P, addend -4. No masks.
Binding is target-assisted. The separate operation at 0x5593ec0 supplies
shared calls and LEAs, including the particular instance of the nonunique
Result message and the two cleanup functions. Other inputs are the
independent call pair above, R_X86_64_RELATIVE GOT records and the
_Unwind_Resume PLT entry. The verifier does not extract any replacement
displacement from the three measured functions. [records.json](records.json)
contains every field, source symbol, destination, raw difference offset,
section hash and unplaced CIE, FDE and LSDA. It checks 32-byte CIEs and
76/76/84-byte FDEs after setting their PC-relative pointers with the
observed section addresses. LSDAs match directly over 48/48/64 bytes.
The verifier checks eight division boundaries per cursor. It rejects
1,167 one-bit body changes, 34 shifted destinations, three shifted VAs
and three Location alias or sibling-call substitutions.

The helper bodies, runtime implementations, nominal payloads, remaining
data, vtables and full component denominator are open. No new extent
or gate credit. Next resolve the operation's book-side call at 0x58ef750
and distinguish the two 696-byte vector cleanups from their own callers.
