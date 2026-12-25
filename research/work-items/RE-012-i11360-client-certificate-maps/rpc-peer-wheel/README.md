# RE-012 #11360 | Does a resumed failed peer refresh queue or complete?

Network transport and node runtime, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a8b56be2788ac44d10efae9c9bed46b83695a96a.

## Evidence

Change types: non-ui

Proof of change: rpc-peer-ticks ended at the registration tail jump.
Continue its 36 synthetic diagnostics from 0x5cea7c0 through the
0x5cea8d0 call to 0x5cf6880 and return to 0x5cf2e4b. See
[native.txt](native.txt) for visited ELF VA bytes and half-open FDE hashes.
The wheel at lock+8 gets the entry at timer+32. At 0x5cf689f
deadline <= elapsed (unsigned) returns (1,entry). The caller clears
entry+56 and sets entry+24 to all ones. Future insertion returns
(0,deadline), retaining the tick in both +16 and +24. Both unlock.

Test results: [offline.log](offline.log). Independent standalone Rust
classifies all 51 valid cases identically to interpreted target code.
The highest different six-bit group, capped at five, selects the tier.
With six ordered tier numbers at stride 0x410, the selected group of
the deadline indexes a 16-byte head/tail pair. Check both links,
the previous head backlink and the +0x408 bitmap. A 5000 ms timer
goes to 2/1 at zero and 0/8 at 4999, completing at 5000 and 5001.
The 2^36 boundary wraps the bucket within tier five.
Runtime logs: [frames.log](frames.log) includes 15 valid variants and
three separate mutations before insertion or linking. Duplicate head,
all-ones deadline and tier 11 reach 0x5cf6976, 0x5cf695d and
0x5cf69b2 respectively. Stop before their diagnostics.

## Reproduce

Linux repository root, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0.

~~~sh
set -eo pipefail
q=research/work-items/RE-012-i11360-client-certificate-maps/rpc-peer-wheel
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/check.sh" | diff -u "$q/offline.log" -
~~~

## Limits

Inherit previous timer fixtures. Synthetic uncontended running driver,
zero time origin, lock+40 set to one to skip driver notification for
positive ticks. No captured execution, races, timer advancement or
live peer claim. Rust predicts selection only. No byte comparison,
masks, registry request or gate. Next follow waker registration and
poll result through the peer caller.
