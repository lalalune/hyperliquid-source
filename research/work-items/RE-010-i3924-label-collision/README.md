# RE-010 #3924 · Does the deployer name validator construct the search iterator?

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses in artifacts/node/115/hl-node. Reference
435cc5d468e809f5cc93ce1e7887c746b8ec16b3. The action-dispatch investigation
follows the label setter into dex-registry. The [owner inventory](../RE-001-node115-seven-component-closure/members.tsv)
assigns 0x446a8e0 and 0x37c1a00 to dex-registry. No gate change.

## Evidence

Three complete caller FDEs have indirect calls through 0x64e7d18.
The ELF RELATIVE addend is 0x446a8e0. [census.json](census.json) has
the instruction bytes, dynamic records, full bodies, fields and frames.

| Start | Length | Call |
|---|---:|---|
| 0x2c55890 | 395 | 0x2c558e2 |
| 0x2c5f370 | 735 | 0x2c5f515 |
| 0x4469de0 | 2681 | 0x446a3b2 |

The validator FDE covers [0x446a8e0,0x446ab09). At +0x38 it calls
0x43cd5b0 with the four bytes at 0x45a090 (`spot`) and the proposed
name. On a miss, +0x53 calls through 0x64e6a68 to 0x446af70. The
aligned lookup result starts at rsp+16. Tag 0x1a2 returns true. Otherwise
the code copies 112 bytes to rsp+128, repeats the tag check there and
calls 0x44e0810 at +0xd9 on the failure path.

The code then reuses rsp+16 for the iterator. A mode word at +0x188
equal to 1<<63 selects the tree projection. Otherwise the head, length
and capacity determine two ranges with 104-byte stride. At +0x1b7 the
validator passes the iterator and saved name descriptor to 0x37c1a00.
RDX points at rsp+88. Its incoming value is unused by the search.
The ring consumes only the first five iterator words. The remaining
stores also occur on that path, so ascribing a count to the last word
for a ring would overinterpret the bytes. After a miss, the pending
vector at +0x220 supplies 56-byte rows with name pointer and length at
+8 and +16. The comparison goes through 0x64df9f8 (GLOB_DAT bcmp).

## Implementation and comparison

[validate.rs](validate.rs) adapts the MIT [prior validator](../RE-010-i3920-dex-registry-rebuild-name-collision/candidate.rs)
and [iterator](../RE-010-i3924-label-search/search.rs). The prior 552-byte
candidate used integer projections and external calls. This build uses
VecDeque and BTreeMap iterators in one enum and a Vec of pending rows.
A scratch union models the nonoverlapping lifetimes of the result and
iterator. ManuallyDrop wraps a pair with no destructor. Weak linkage
keeps the third argument at the call site while the search ignores it.
These are compiler and layout hypotheses. Original declarations, linkage,
and build settings remain unknown.

| FDE | ET_REL raw | Outside RELA | rust-lld | Sparse placement |
|---|---:|---:|---:|---:|
| 0x446a8e0 | 530/553 | 529/529 | 551/553 | 553/553 |
| 0x37c1a00 | 327/337 | 325/325 | 337/337 | 337/337 |
| 0x37c4200 | 536/552 | 536/536 | 548/552 | 552/552 |

The Rust FUNC sizes, sections, target FDE lengths and linked sections
agree. Only the unplaced validator is registered. [bodies.bin](bodies.bin)
contains its ET_REL bytes. The two callees have separate comparisons.
All 13 operands are four-byte PC32, PLT32 or GOTPCREL with addend -4.
For the validator they start at decimal offsets 41, 57, 85, 218, 440 and
497. [group.ld](group.ld) fixes section VAs. Both direct iterator calls
resolve to definitions in the same object. The link places lookup at
0x64df9f0 instead of 0x64e6a68 and unwrap_failed at 0x64df9e8 instead
of 0x64df830. This accounts for the six differing bytes. Sparse placement
uses the checked #115 destinations. The spot literal, both Location
records and their 96-byte path agree. No vtable is used by the validator.

LLD discards unwind sections in this limited link. [verify.py](verify.py)
separately relocates the compiler records. The validator FDE at 0xebbfe8
(80 bytes) and CIE at 0xca6ed8 (24 bytes) agree exactly. No LSDA there
or for the search. The tree next method also matches its personality
reference and 16-byte LSDA at 0x2caca0.

The substring and disposal symbols in the primary link are six-byte
forwarding boundaries. Lookup is an import. A separate build calling
str::contains directly with Pattern::is_contained_in retained gives
the identical validator object body and a direct relocation to that
specialization. Its 2,245-byte helper misses the 2,437-byte extent.
Existing [substring](../RE-009-i3910-storage-relocations-wave4/),
[lookup](../RE-001-i3920-dex-registry-relocations/) and
[disposal](../RE-010-node115-error-drop-copies/) comparisons remain
separate. This experiment leaves their integration, dynamic import
behavior, error ownership, panic paths and whole-image layout open.

## Typed lookup link

[joint.py](joint.py) uses a second build to test the six-byte call
at 0x446a933. It replaces the fully initialized fixture envelope with a
shared [repr(u16) enum](result.rs) and both low-word comparisons with
matches on Found. This avoids reading uninitialized payload bytes from
an error return. The caller still equals bodies.bin. [houses.rs](houses.rs)
adapts the MIT [clearinghouse model](../RE-007-node115-dex-registry-logic-byte-matches/main.rs).
It produces a separate provider object with -O, one codegen unit,
overflow checks, no LTO and the recorded source path remap.
[joint.ld](joint.ld) fixes the GOT base at 0x64e6a50. LLD emits a real
RELATIVE record at 0x64e6a68 with addend 0x446af70, the lookup FUNC in
the link. The caller agrees on 551/553 bytes. Only the bcmp reference
differs in this link, because that slot now sits at 0x64e6a70.

The provider has 220/254 raw, 218/218 outside nine fields, 254/254
after separate destination placement. Its 84-byte FDE at 0x12a4e04,
32-byte CIE at 0x103d604 and 36-byte LSDA at 0x33a838 agree after
placement. Shifts of ±1, the adjacent 0x446b070 copy and every one-byte
mutation fail. No registration for either lookup. The empty name selects
the first entry or panics on an empty registry. For other names, the
0x510-byte stride, exclusion at +0x378 equal to i64::MIN and name
descriptor through +0x4a0 support the scan. The error tag is 0x156.

[joint.json](joint.json) retains the two linked sections, sparse comparison,
frame bytes, bindings and data limits. The 43-byte panic literal is exact.
The source path at 0x434c18 was supplied via remap. Location at 0x648b990
has line 11 column 29 versus this build's 44 and 71. The error vtable at
0x648c5f8 agrees in size, alignment and raw unrelocated layout. Its two
target RELATIVE records resolve to 0x44e0810 and 0x46ef6d0, corresponding
to compiler drop and Debug references. Neither method body is claimed.
The entire provider comparison uses destination constraints independently
of the small link, which has different helper, panic and data addresses.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, pyelftools 0.33,
rustc 1.95.0 (59807616e), LLVM 22.1.2 and bundled rust-lld.
The verifier builds twice with RUSTC_BOOTSTRAP for weak linkage, edition
2021, -O, overflow checks, ThinLTO, one codegen unit, save-temps and
tail-dup-size=1. The alternate Pattern build uses its feature flag too.
No external crates. Only authored tests execute.

```sh
p=research/work-items/RE-010-i3924-label-collision
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$p/validate.rs"
RUSTC_BOOTSTRAP=1 rustc +1.95.0 --edition=2021 -O --test "$p/validate.rs" -o work/label-collision-tests
work/label-collision-tests
python3 -B "$p/verify.py" | cmp - "$p/offline.log"
rustc +1.95.0 --edition=2021 -O --test "$p/houses.rs" -o work/label-houses-tests
work/label-houses-tests
python3 -B "$p/joint.py" | cmp - "$p/joint.log"
python3 -B -m unittest tests.test_unwind_comparison_115
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

[offline.log](offline.log) records the result. Increasing the stride to
112 changes the three validator multipliers at +353, +360, +367 and
the three search advances at +62, +136, +247. Default tail duplication
gives a 350-byte search. Each positive build checks length ±1, all 1,442
single-byte mutations and 13 wrong destinations. Tests exercise wrapped
rings of lengths 2 through 17, a 257-row tree, empty containers, UTF-8,
embedded NUL, case, success-tag neighbors and cleanup order using local
fixtures. Next bind the real error drop and Debug implementations in the lookup link.
