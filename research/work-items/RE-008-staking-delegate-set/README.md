# RE-008 #3928 · Set membership at 0x2c68db1

Staking, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 20fb72a422 with [the two cleanup paths](../RE-008-staking-delegate-joined/).
Can the 207-byte lookup used after the selector at 0x2c68da5 be
reproduced by a set that also supplies the actual lazy initializer?

## Evidence

The [first experiment](../RE-008-staking-delegate-registration/) used a
unit-valued BTreeMap and a six-byte thunk. In this build all three
consumers of the collection type use BTreeSet of the ledger's 20-byte
Address. The compiler lowers contains to a call to BTreeMap::get in
the caller at 0x2c68db1. It agrees with the original unit-valued
map comparison at 0x243c970. Both forms reproduce the caller.

ELF VA 0x2c68da5 calls 0x46f40b0 through 0x64e7e80. The selector's
tag-3 path uses the cell at 0x64fdb90. Its pointer now binds to the
277-byte initializer at 0x46e7ec0. That function uses a second cell at
0x64fdb30 with initializer 0x46e83c0. Both reference the same two
compiler sections for the Once vtable and Location. The 40-byte
vtable at 0x6493680 has pointer slots +24 and +32 to separate
78-byte callbacks. Their raw text agrees, but their target VAs and
placed text differ. The two cells, vtable, three Locations and file
paths are checked before and through pointer relocation. The initializer
clones the base set via 0x391c6a0, appends one key and collects via
0x451de70. The first 16 key bytes at 0x7db8d2 and four immediate bytes
at 0x46e7fae agree with the compiler's 20-byte literal.

## Implementation and comparison

build.sh adapts the MIT [four keys](../RE-010-node115-chain-ext-address-sets/)
and [tag-3 collector](../RE-001-node115-l1shared-high-tag3/) to the caller's
transparent address type. It exposes the tuple constructor to the selector
crate and compiles the slice reference upstream. The latter gives a
437-byte collector, up from 436 in the initial experiment. The caller
and selector use the joined build's dependencies. The caller uses the
same two backend branch-folding settings and byte-identical post-ThinLTO
bitcode per codegen unit. No target bytes enter the build.

Two fresh builds of set.o agree. [offline.log](offline.log) records the
exclusive FDE ranges, raw equal counts, counts outside four-byte fields,
field counts, comparison type and compiler SHA-256. [bodies.bin](bodies.bin)
contains compiler text in that order. [records.json](records.json) gives
offset, relocation kind, addend, symbol, section and destination for
each field. PC32, PLT32 and GOTPCREL use destination + addend - field VA.
The first six rows match over all 1,469 placed bytes with 38 fields
and 1,318 raw equal positions. The initializer's +21 and +135 fields
have addend 11 for the length comparison with a trailing immediate.

Including the base set, clone, collector and six child functions, the
15 FDEs agree over 7,349 placed bytes. There are 6,808 raw equal
positions and 6,805 outside 136 four-byte fields. The two 139-byte
drop bodies share raw text but have distinct incoming edges and FDEs.
Both bind to the same iterator cleanup at 0x39094e0. The recursive
clone calls bind back to their own section. The verifier checks
the three 20-byte key literals, assertion messages, additional panic
Locations, memcpy and memmove imports, allocator slots and the shared
sort slot at 0x64e4e08. CIE, CFI and exception tables agree with four
extra trailing CFI padding bytes on the base set and 0x3547170 only.

## Controls and limits

Changing the initializer to the unit-valued map gives 276 bytes.
Default branch folding gives a 718-byte caller. Both control bodies
are retained. Swapping either cell's initializer reference, corrupting
each placed body's first or last byte or perturbing its first relocation
addend rejects all 47 bad objects. This supports the set interpretation.
It does not establish the original source type.

The joined experiment independently covers the caller's other branches.
Registration and deadline remain external references in set.o.
No additional window, ownership or gate credit. Four deeper endpoints are recorded separately. Three match outside
their own fields in this build. At 0x39094e0 the compiled dying_next
body is 938 bytes like the target but differs outside its fields.
None of these four enters the totals. Next resolve that mismatch and
compare the non-3 branch through 0x64e5be8.

## Reproduce

From repository root on Linux x86-64 with GNU ld 2.42, patch, rustc
and Cargo 1.95.0, Python 3.12, Capstone 5.0.7 and pyelftools 0.33.
All builds are offline. No compiled program or captured node runs.

```sh
p=research/work-items/RE-008-staking-delegate-set
j=research/work-items/RE-008-staking-delegate-joined
r=research/work-items/RE-008-staking-delegate-registration
for d in set115-a set115-b; do
    bash "$r/build.sh" "$d"
    bash "$r/clock.sh" "$d"
    bash "$j/build.sh" "$d"
    bash "$p/build.sh" "$d"
done
python3 -B "$p/verify.py" work/set115-{a,b} >work/set115.log
cmp "$p/offline.log" work/set115.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## One object for the full caller comparison

The additional experiment builds on this set.o and the joined packet.
It compiles the reader against the **same** ledger rlib as the set
caller, then adds the clock, Chrono and base codegen objects selected
by the registration build (see the object globs in integrate.sh).
The four indirect calls at 0x2c68cdc, 0x2c68d79, 0x2c68da5 and
0x2c68e40 now all resolve to definitions alongside the initialized set.
The ledger's monomorphized Rust symbol suffixes change with the upstream
type and slice reference. integrate.py checks their complete names
using a separate suffix map. The set verifier follows the selector's
cell into the initializer. The joined verifier checks the two cleanup
trees and clock on the same total.o.

[integrated.log](integrated.log) records the common object digest,
comparison digest and each unique interval's raw equal count, field
count and compiler text digest. The raw bytes are already retained in
the two bodies.bin files. Both builds agree over 33 distinct FDEs
after merging the shared caller, lookup, selector and both Once
callbacks. No search copy adds a second count. Of 17,133 text bytes,
16,109 agree raw and 16,069 are outside the 266 relocation fields.
All 17,133 agree after placement. The extra CFI padding here is four
bytes on the deadline, both Chrono helpers and the duplicate reader
search. Redirecting each indirect call to any of the other three
compiled targets rejects all 12 corrupted objects. The unresolved
ledger helpers and iterator mismatch above remain. This is a static
relocatable link, with no additional registry credit.

After the builds above, from repository root run

```sh
p=research/work-items/RE-008-staking-delegate-set
for d in set115-a set115-b; do bash "$p/integrate.sh" "$d"; done
python3 -B "$p/integrate.py" work/set115-{a,b} >work/integrated115.log
cmp "$p/integrated.log" work/integrated115.log
```
