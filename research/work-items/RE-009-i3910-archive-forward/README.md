# RE-009 #3910 · Who owns the event forwarder at 0x5b57860?

Storage, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 37fd2df1e5. Static analysis. All addresses are ELF VAs.

## Evidence

The [event route](../RE-004-event-route-115/) compared a support function
at 0x5b57860..0x5b579f6 but left ownership unresolved. The apparent
queue at offset 496 is the third database table. [census.py](census.py)
checks the constructor, forwarder, three complete store FDEs and common
batch write function. It records the instructions behind this assignment
in [census.json](census.json). Storage owns the group operation. The
outer asset callback and the individual record formats retain their
existing allocations.

At 0x51d04d9 kind 23 selects the blocks route. Its destination at
rsp+648 becomes the third argument at 0x51d04f9. Constructor 0x5b57a00
builds kinds 21 and 22 at rsp+176 and rsp+424. It copies the three
248-byte routes into offsets 0, 248 and 496 and a 176-byte writer into
offset 744. See the [router study](../RE-009-node115-db-router-callers/)
and [reader projection](../RE-009-node115-archive-index/). The original forwarding projection reserves 256 bytes for the sink.
The build narrows it to the observed 176 bytes and tests the resulting
920-byte group. The object still matches. Only the first word and
address of the writer are used, so this size comes from the constructor.

| Execution order | Offset | Forward call | Store | Value encoder | Batch put | Submit |
| --- | ---: | --- | --- | --- | --- | --- |
| Block hash to height | 248 | 0x5b57909 | 0x57c49f0 | 0x57d00b0 | 0x57c4e34 | 0x57c4fc2 |
| Transaction hash to pair, per row | 0 | 0x5b57973 | 0x57c5120 | 0x5b57740 | 0x57c5585 | 0x57c573d |
| Height to block and receipts | 496 | 0x5b579af | 0x5828a30 | 0x5af60d0 | 0x5828d8b | 0x5828e9a |

The word saved from event +544 also goes to the big-endian height
key builder at 0x5828b78. Each store tests kind at +64. The comparison
against 23 and the set bits of 0x1c800000 select compact encoding for
the first two and named encoding for the third. The
[transaction writer](../RE-009-i3910-archive-lookup-writer/) identifies
the two words. The third encoder is still [unmatched](../RE-011-node115-evm-block-writers/).

Each function creates its own batch via 0x64e7390 and puts via 0x64e7398.
After the put these three kinds miss mask 0x1fffe5 and hit 0x1fe00000.
A null tracking pointer or tag 1 reaches submit. Tag 2 branches to the
count update. Tag 0 falls through to batch destruction via 0x64e6f80.
This conditional path does not establish that these constructors enable
tracking. At submit the shared handle at +56 advances by 16. All three
pass their batch to 0x58287c0. It creates options, loads the DB pointer
from +48 and calls through 0x64e6f78, resolving to 0x5d34410. Normal
cleanup destroys the batch at 0x58288be and options at 0x58288c7.
These are separate submissions. The forwarder supplies no evidence of
one atomic update spanning the three tables.

## Implementation and comparison

Two fresh builds adapt the MIT [forward.rs](../RE-004-event-route-115/forward.rs)
and its original object comparator. No new credit for the caller or the three store bodies. The earlier combined replay passed the byte
checks but failed exact JSON comparison. For the selected forwarder only
the symbol hash suffixes for Utc::now and send changed at +45 and +90.
The verifier retains both spellings and requires every other record
field to agree. All Rust object bytes, 11 relocation kinds, offsets,
addends, placements and targets agree. 366/406 raw, 362/362 outside
eight PLT32 and three GOTPCREL fields, each four bytes with addend −4.
Placement uses observed destinations. The registered source is the
unplaced body. CFI, CIE outside the personality reference, and 48 LSDA
bytes agree. The match is unique among indexed FDEs. Controls reject
406 single-byte mutations, a shifted send and nine changed call edges.

## Common batch write comparison

[write.rs](write.rs) retains the published Apache-2.0 rocksdb 0.21.0
DBCommon::write. [write.sh](write.sh) uses the locked table-delete
manifest with bindings only, tikv-jemallocator 0.6.0 and release ThinLTO.
The 16-CGU control emits 370 bytes. One final CGU yields exactly 373
at 0x58287c0..0x5828935. 318/373 match raw, all 301 outside 18 RELA.
The registered source for this dependency uses the 373 placed bytes.

The [370-byte sibling](../RE-009-i3910-rocksdb-crate-census/) at
0x2a0e680 supplies all destinations independently of the target body.
The ordered compiler symbols are compared after removing crate hashes
and normalizing anonymous section suffixes. The check places each
four-byte field at S minus P minus four, follows GOT slots through
dynamic relocations and verifies the four RocksDB C targets against
their registered hashes and names. The two PC32 fields identify the
write-options panic text and db_options.rs line 3195 column 9. The
source and vendor path prefixes and lengths differ. The CIE matches
after resolving the personality reference, CFI agrees with four extra
trailing zero bytes on the object, and 28 LSDA bytes agree. Controls
reject shift, truncation, 373 flips and 18 redirects. The masked FDE
is unique. Neither sibling nor native dependencies get duplicate credit.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7, rustc
1.95.0 (59807616e) and LLVM 22.1.2. [build.sh](build.sh) uses the
locked offline schedule-request dependencies including chrono 0.4.38,
opt-level 3, overflow checks, ThinLTO, 16 CGUs and a single LLVM thread.
Only the independent layout and routing tests execute. They exercise
zero, one and three rows, the optional writer and the cache guard.

```sh
set -eu
p=research/work-items/RE-009-i3910-archive-forward
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in a b; do
    bash "$p/build.sh" work/fg76$i
    bash "$p/write.sh" work/wg76$i
    python3 -B "$p/census.py" work/fg76$i work/wg76$i >work/fg76$i.replay
    cmp "$p/offline.log" work/fg76$i.replay
done
```

Initial capture added --write, then --register and make catalogue.
One first-party relocation-qualified body and one placed dependency. No gate change. The
compiled projection uses opaque callbacks. Cache internals, resolver,
recursive drop at 0x5b222f0, full store comparisons, helper linkage,
durability and the storage denominator remain open. Next compare the
0x57c49f0 height writer and its pending tree lookup at 0x51ebd90.
