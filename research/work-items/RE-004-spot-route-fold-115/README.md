# RE-004 #3908 · Spot pair conversion in a consuming iterator

Assets research allocation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 435cc5d468. Two Rust alloc dependency FDEs in ELF virtual
addresses, [0x58688c0, 0x5868acd) and [0x5962040, 0x5962146).
Two relocation-qualified comparisons, zero raw-identical bodies, no first-party credit or gate change.

## Reproduce

From the checkout root with rustc 1.95.0, LLVM 22.1.2, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33 on Linux x86-64, run

```sh
p=research/work-items/RE-004-spot-route-fold-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
elf=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x58688c0 --stop-address=0x5868acd "$elf"
objdump -d -Mintel --start-address=0x5962040 --stop-address=0x5962146 "$elf"
objdump -d -Mintel --start-address=0x3d19aa0 --stop-address=0x3d1a065 "$elf"
```

The replay builds the locked b19 allocator offline, then compiles two
independent sets of objects with four codegen units, opt-level 3,
overflow checks on and default inlining. A third object build disables
the separate index helper for a negative control. Only the Rust tests
execute. The initial stdout is from
`bash "$p/replay.sh" --write >"$p/offline.log"`. The vendored allocator
warns about mipsel and powerpc64le cfg values. Registration uses
`python3 -B "$p/census.py"` followed by `make catalogue`.

## Observations

The [earlier exchange comparison](../RE-010-i3919-exchange-try-process-t648/README.md)
found two callers of 0x5962040 and left the element and closure open.
Here 0x5962087 and 0x596208a initialize RDX and RCX to the same pointer
before calling 0x58688c0. The fold increments the source cursor by 648
before its indirect call at 0x58689c3. It copies the first 592 bytes,
swaps the two qwords starting at +592 with PSHUFD 0x4e, and preserves
the following words, twelve bytes at +632 and the flag at +644.

The call slot 0x64e6428 has RELATIVE addend 0x3d19aa0. That function
bounds-checks the first swapped word against the length at RSI+16.
The panic location names l1/src/spot_meta.rs 590:25. A zero second word
branches to error byte 9 and tag 3 before that check. The peer path
calls [the map](../RE-004-spot-map-115/README.md) at 0x3d19df0 and
[the two-record helpers](../RE-004-spot-product-115/README.md) at
0x3d19e00 and 0x3d19fcf. The product helper stores the multiplicand
at +592 and the index argument at +600. This accounts for the swapped
order between the output and the next call input.

Error 9 can also originate in the peer conversion. The indirect call
at 0x3d19d23 uses slot 0x64e4ee8, relocated to
[0x3c06980](../RE-004-paired-quote-115/README.md). With a resolved peer
and exactly one peer spot, price 100000000 yields 9 while a higher price
yields 8. A non-singleton yields 0 before this price check. All three
return zero in word two. The route tests this word at 0x3d19d31 and
copies byte zero of the peer result to output +8 at 0x3d19eef before
writing tag 3. Thus seeing 9 alone cannot distinguish a zero input
from a zero complement. These are static branch observations. Tests
script the route boundary and do not execute the peer implementation.

The fold forwards byte +8 for tag 3. Tag 2 instead writes 23 at
0x5868a70..0x5868a78. Both stop without advancing the destination.
The two remaining valid tags retain their payload and advance RCX's
saved cursor by 648. The source cursor has consumed the failing row.
The unwind path at 0x5868aa2 computes the number of completed rows by
dividing the byte distance by 648 and drops them before resuming.
0x59620de and 0x5962101 use the same slice routine in the caller.

## Comparison and controls

[rows.rs](rows.rs) adapts the repository's MIT spot-product layout.
The inferred operation is a move closure over metadata and an optional
mutable balance, followed by Result collection in place. The error enum
models the earlier 0x25 niche observation. Placeholders do not identify
individual variants. Seven tests use a scripted route, including empty
and successful collections, unchanged allocation address, missing and
forwarded errors at four positions and panics with zero to three completed rows. A spare-capacity case
checks that the output keeps both the base pointer and capacity.

[census.json](census.json) preserves both hashes, target bytes, source
RELA, disassembly checks and frame data. [bodies.bin](bodies.bin) is
the concatenation of four unmodified object functions. The verifier checks
that each intra-object reference names the actual definition in the same
codegen unit. Each field uses destination minus the next PC with RELA
addend -4. The offsets below are relative to each function start.

| Function | Raw | Outside disp32 | PLT32 offset → destination | GOTPCREL offset → slot |
| --- | --- | --- | --- | --- |
| 0x58688c0 fold | 513/525 | 509/509 | 513 → 0x5948190, 521 → 0x63f0a50 | 79 → memcpy 0x64df508, 261 → route 0x64e6428 |
| 0x5962040 collect | 240/262 | 238/238 | 78 → 0x58688c0, 159 and 194 → 0x5948190, 250 → 0x5953a30, 258 → 0x63f0a50 | 221 → sdallocx 0x64df4a0 |
| 0x5948190 slice drop | 187/190 | 186/186 | — | 30 → sdallocx 0x64df4a0 |
| 0x5953a30 shunt drop | 61/68 | 60/60 | 34 → 0x5948190 | 62 → sdallocx 0x64df4a0 |

The collector has incoming calls at 0x50f9ad3 and 0x50fb523. It takes
the written end from stack +0x30 and computes the row count from the
byte distance to the allocation base. The right shift by 3 and multiply
by 0x2c3f35ba781948b1 (inverse of 81 modulo 2^64) divide valid distances
by 648. It clears capacity and replaces all three pointers with 8 before
dropping the unconsumed tail. It then writes the saved capacity, base
and count at output +0, +8 and +16. The second slice call and capacity
check belong to disposal of the emptied iterator. The unwind edge at
0x5962139 drops the shunt, including the remaining rows and allocation,
after the fold has disposed of its completed prefix.

All four placed bodies agree including 13 reference fields. CIE, CFI
and the two LSDAs compare with zero additional CFI nops. All 1045
one-bit changes and 13 shifted destinations fail the placed comparison.
Of 157 equal-size text FDEs only the collector matches its mask. Of
62 fold candidates two pass. The other at 0x27058e0 calls 0x2776f90
for cleanup, 252 bytes against 190 here. It is excluded. The
[iterator packet](../RE-001-i3906-iterator-tag-loops/README.md)
already accounts for both cleanup functions. No new credit for either
cleanup or the shunt copies at 0x2826700 and 0x59cf3f0.

## Build sensitivity and limits

The standalone control (see `--cfg standalone` in replay.sh) gives a
636-byte fold with inline cleanup and a 332-byte collector. With
`-C llvm-args=-inline-threshold=205` the standalone build gave a
525-byte fold with four extra CFI nops and a 333-byte collector with
extra unwind paths. The separate unique_indices sort and dedup
instantiation changes compiler partitioning. It places all four bodies
in one codegen unit and the extra unwind paths disappear. It is never
called by the collector and carries no claim about sorting in the node.
This experiment does not identify the target build graph.

The exact row types, route implementation, allocation and unwind libraries,
and integrated linkage remain unresolved. Next compare the bounds and
map lookups in the 1477-byte 0x3d19aa0 route body.
