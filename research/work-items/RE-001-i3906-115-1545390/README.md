# RE-001 #3906 | Which count calls unwind through the mutex guard?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 3a2ab957b183a2955a8848616ff36a956d078d9c. Static call and exception
metadata recovery only. All addresses are ELF VAs.

## Observations

The foundation binary inventory lists this operation under caller 0x154c0c0.
Entry 2520 (zero based) of .eh_frame_hdr selects FDE 0x104fbe8,
CIE 0x103d604 and range [0x1545390,0x15458f1). Its signed PC-relative
augmentation points to LSDA 0x179544. The [log](comparison.log) gives all
five half-open call-site rows, all nine calls, and the cleanup instructions.
The table has two distinct nonzero landing pads.

* The indirect initializer at 0x15453dc and hour call at 0x1545402 share
  action zero and pad 0x15458c7 with growth at 0x154589d in a separate row.
  The intervening row has no landing pad for bcmp, contended acquire or
  normal slow release. The hour call ends exactly at the first row boundary.
* At 0x15458c7 the pad saves the exception in r14, attempts a locked byte
  change from 1 to 0 through r13 and branches on failure to 0x15458de.
  Both that branch and normal slow release pass r13 and zero through
  GOT 0x64e0f38 to 0x5bb5650. Cleanup rejoins at 0x15458d6 for
  _Unwind_Resume through the PLT. The resume call itself has pad zero.
* Only the exceptional slow release at 0x15458e3 has action 1, landing
  at 0x15458eb. Its call resolves via 0x64df4c0 to 0x1680cab, outside
  the covered rows. The replay checks both destination hashes against
  values from research/catalogue/byte-coverage.json entries
  node115-thinlto-5bb5650 (parking_lot RawMutex::unlock_slow, 885 bytes)
  and node115-std-1680cab (core panic_in_cleanup, 20 bytes).

## Inference and limits

This supports one guard surviving initialization, hour extraction and growth,
with a second panic during cleanup routed to panic_in_cleanup. An absent
landing pad alone says nothing about whether a call can panic. The lock
wrapper, exact dependency version, initializer identity at runtime and
original Rust types remain open. No runtime, full helper closure or gate claim.

The [prior negative](../RE-001-node115-foundation-critical-counts/records.json)
and [original log](../RE-001-node115-foundation-critical-counts/validation.txt)
remain in place (log SHA-256
`40c5eb7e12ef5857b889bcd468c05b1e944fe79f932ce2c6c3ef8824f53c2d0b`).
The replay retains the prior object's complete hash, relocation list and
call forms. The original rustc 1.95.0 candidate remains 1352 versus 1377
bytes, one unmatched extent, no masking or aligned credit. Its LSDA is
unmeasured. Next compare its exception rows against these five ranges
and check the candidate's RIP-indirect call at +0x2ae against the target's
register-indirect bcmp. No rebuild was performed.

## Offline replay

From repository root with Python 3.12.14 and Capstone 5.0.7 (Darwin arm64
host). Reads the authenticated ELF and prior records. Four in-memory
controls alter a boundary, pad, action and cleanup destination.

```sh
p=research/work-items/RE-001-i3906-115-1545390
python3 -I "$p/replay.py" | diff -u "$p/comparison.log" -
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```
