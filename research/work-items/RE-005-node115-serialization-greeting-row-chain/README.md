# RE-005 #3929 · Does the greeting map share its length reader with the signature limbs?

Serialization. Static ELF analysis of Linux x86-64 node #115,
artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
References ba7e732ed6 and c0dcf4100d. The [wide map](../RE-005-node115-serialization-wide-maps/)
build left a 509-byte callback against 428 and two 247-byte sorts
with differing instructions. The [address and signature](../RE-005-node115-serialization-addr20-signature-decode/)
comparison used a stand-in at the signature boundary. This packet
checks both sides of those edges together.

## Observations

The map at 0x2dd25f0..0x2dd27b5 references its callback at field
+16 and calls 0x232be90..0x232c13f at +26. That vector uses the
callback indirectly. Its +35 call field reaches the same scalar as
the four limb reads. The verifier requires the same compiler symbol
on all five edges. Offsets below are relocation sites from FDE start.
Addresses are ELF VAs with exclusive ends.

| Reader | Extent | Outgoing decoder fields | Raw | Outside RELAs |
| --- | --- | --- | ---: | ---: |
| Row | 0x2455370..0x245551c | +24 address, +96 signature | 422/428 | 420/420 |
| Address | 0x2cd7d20..0x2cd7d86 | none | 102/102 | 102/102 |
| Signature | 0x2cd7830..0x2cd7953 | +20 and +71 limbs | 287/291 | 283/283 |
| Limbs | 0x2cd7d90..0x2cd7fac | +95, +168, +235, +305 scalar | 508/540 | 508/508 |
| Scalar | 0x2cd7ac0..0x2cd7ba5 | +172 slow, +196 and +220 invalid | 213/229 | 213/213 |

The four new comparisons sum to 1,319/1,361 raw and 1,313/1,313
outside 12 RELAs. The scalar was already in the wide map build.
For the 540-byte body the unwrap and refund Locations at +517 and
+530 reference 0x644f218 and 0x644f3a0. Their path pointers, lengths,
lines and columns match the [limb study](../RE-008-node115-consensus-signature-limbs/).
The target names impls.rs at 499,20 and decoder.rs at 93,13.
The object names pair.rs at 236,36 and 232,13. At +523 and +536
the GOT slots are 0x64df830 and 0x64df848. The verifier checks
these targets separately from the two Location mismatches.

The caller reaches 0x4f3b530 through +384. Its +174 call selects
0x23b6cc0, which reaches 0x36f7cd0 through +348. These two branches
reproduce all ten [proof sort](../RE-005-node115-serialization-qc-sort-chain/)
FDEs. The comparison follows the symbols through both cycles and
rechecks the node's jump slots, pivot recursion, panic data and
call destinations. The earlier proof build uses a different map
and callback.

## Reconstruction and controls

[lower.py](lower.py) compiles the prior greeting map with the address
wrappers from the record comparison. [row.rs](row.rs) reconstructs
the signature fields individually. It retains a distinct wire type
and a helper in the second tuple position. The inline u8 reader and
the safe four-word collector from RE-008 replace the signature
stand-in. The collector claims 32 bytes before refunding eight
at each word, preserving the first explicit error return. The
source layout, helper names, specialization and crate boundaries
are hypotheses. No signature validation is inferred.

Moving the word collector into its own module produces a 543-byte
reader. Removing the retained signature function pointer produces
288 bytes at the signature boundary. The verifier checks the other
four functions along each affected path, captures the failed bodies,
and rejects byte and field corruption plus four substitutions
including the alternate callback at 0x24e80f0 and scalar at
0x5821250. Only actual four-byte object relocation fields with
addend -4 are masked. The checker separately verifies the target
displacements. [records.json](records.json) indexes [bodies.bin](bodies.bin)
and preserves raw frame records. [offline.log](offline.log) lists VA,
size, raw equal bytes, fixed bytes, relocation and symbol counts.

## Upper reader comparison

[upper.py](upper.py) independently tests the other specialization
with the [greeting signature harness](../RE-005-node115-serialization-greeting-signature/).
This uses the MIT bincode 2.0.1 collector unchanged from the cached
crate, SHA-256 36eaf5d7b090263e8150820482d5d93cd964a81e4019913c972f4edcc6edb740.
The decoder uses the question-mark operator for the initial claim.
The fork and caller each use one codegen unit. The caller uses
--emit=obj and -Clto=off. No compiler-internal attributes are needed.

The four PLT32 calls at fields +95, +162, +229 and +292 in
0x5821540..0x582171f bind to the same 229-byte scalar at
0x5821250..0x5821335. Replacing any one destination with the
lower scalar fails. The jump tables at 0x935bdc and 0x935c24,
GOT slots 0x64e6c38 and 0x64e7f78 and the shared bodies at
0x58225c0 and 0x5822700 are checked too. The last two bodies
are already in the lower comparison. The four upper FDEs have
987/1,038 raw bytes, 978/978 outside 15 fields and all 140 linked
CFA bytes. The Location fields at +456 and +469 reach 0x64b0f08
and 0x64b0ff0, with the same target filenames and coordinates as
the lower reader. The object names bincode_fork.rs at 492,40
and 175,13. See [upper.json](upper.json), [upper.bin](upper.bin)
and [upper.log](upper.log).

The upper caller at 0x542efe0 measures 482 bytes. The single-unit
build emits 486. Changing the caller to ThinLTO and sixteen units
reproduces its 482-byte text outside RELAs but reduces the group
reader to 144 bytes. Both failures are saved. This comparison
establishes the four upper reader bodies together and leaves the
upper caller outside the set.

## Reproduce

From the repository root on Linux x86-64, Python 3.12.3, Capstone
5.0.7, rustc 1.95.0 (59807616e), edition 2021, opt-level 3, checked
overflow, v0 symbols, ThinLTO. The sort and tree support libraries
use three and six codegen units. The caller uses sixteen. Use the
same frozen offline four-job tikv-jemallocator 0.6.0 dependency
build and cached peer-entry lock inputs as the wide map. Each
replay compares two independent builds and both controls with
the committed capture. Initial capture used --write. No compiled
decoder or captured executable is run.

~~~sh
p=research/work-items/RE-005-node115-serialization-greeting-row-chain
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/lower.py" >work/greeting-row-chain.log
cmp "$p/offline.log" work/greeting-row-chain.log
python3 -B "$p/upper.py" >work/greeting-upper.log
cmp "$p/upper.log" work/greeting-upper.log
~~~

## Results and remaining scope

The lower build covers 30 disjoint FDEs with 26 distinct compiler body
hashes, 22,817/23,605 raw bytes and 22,789/22,789 outside 204 fields.
The two symbols at 0x26c75f0 and the two at 0x5822700 must agree
within each pair. Each address counts once. All 30 linked CFA
programs (1,354 bytes) and ten LSDAs (253 bytes) agree using the
prior frame padding and personality relocation rules.

These are overlapping registered windows. No new byte credit or
gate change. Location data, imported bodies, runtime edges and
final linked placement remain open. Can a single compilation preserve both
the upper caller at 0x542efe0 and its 479-byte callee at 0x5821540?
