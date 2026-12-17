# RE-006 #3915 · Which slot reaches the spot rejection vector?

Orderbook, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 9938dc2adc4deddb58898d183304622f68701bec.

## Evidence

Change types: non-ui

Proof of change: The spot-priority baseline stopped at 0x593269f.
Book::first_asset in src/node115-order-group-admission/src/conversion/consumer.rs
now connects the first spot conversion to SpotRegistry, the restricted
identity table and both caller frames. A hit can reach price scaling
with both distinct initialized images intact.

Observed ELF VAs (text offset VA minus 4096). The 0x517c040 callee
takes row +32 to 0x46aac00 via slot 0x64e5b38. The first external ID
was already partitioned by 0x55650b0, so subtract 10000 only on the
lower spot interval. At 0x46aacf7 a miss writes 0x195 to resolver
scratch (rsp+48). At 0x517c2b4 all 112 bytes propagate to the priority
slot. A hit stores the success word, qword one and market at +0/+8/+16.
Slot 0x64e6a80 resolves to 0x421a3c0. Membership and a clear side low
bit select the word-only 0x19c at 0x517c319, leaving prior delay and
tail intact. Otherwise row +16, market and state +144 reach 0x593d7e0.
Names are inferred from the linked projections.

The error path at 0x59328c5 copies overlapping lanes, including the
last 16 bytes at 0x5932912. The input is released at 0x5932989.
First-row failure implies zero prepared capacity. Twice the auxiliary
capacity is tested at 0x59329b4, skipping zero and the absent sentinel.
For valid descriptors the remaining sizes are positive and use stride
32. The outer 0x55659c0 then requests a single 112-byte item.

Test results: From repository root on Linux x86-64 run

```sh
p=research/work-items/RE-010-node115-order-group-admission
bash "$p/spot-first-asset/check.sh"
bash "$p/spot-priority/check.sh"
bash "$p/consumer-routing/check.sh"
```

Runtime logs: offline.log contains the first command's FDEs, slot
bindings, selected visited instructions, toolchain, source and corpus
hashes. The static instruction model starts at 0x55650b0 with synthetic
memory and allocator hooks. It follows the actual resolver, forward,
reverse, drop and identity helper paths. No captured execution.
Two markets, empty outcome and exclusion maps, eight ELF identities,
eight one-bit neighbors and one synthetic identity. Rust 1.95.0 debug
and release each passed 23 tests and 2142 comparisons. Full item,
descriptor and heap events or both scale slots and numeric arguments
agree across 1020 missing markets, 96 restricted returns, 558 allocator
failures and 468 scale calls. Wrong tail patterns distinguish all 1116
owned errors. Side flips change 144 outcomes. Earlier suites passed
1350 and 1236 cases per profile.

Only the first spot row has the namespace guarantee. Successful outcome
mapping with populated tables remains covered separately by spot-roundtrip.
No full body comparison, placement candidate, mask or gate proposed.
Next trace 0x593d7e0 price rounding into 0x593da30 quantity conversion.
