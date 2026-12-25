# RE-012 #11360 | Which connect results retain the peer descriptor?

Transport and node runtime, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 911c12cc9dc33dd7a87220a8399674183ac1c90d.

## Evidence

Change types: non-ui

Proof of change: rpc-connector-sockaddr ended at 0x475b38b. Continue
that one-root trace with descriptor 37. Observed signed EAX test at
0x475b391. On negative results only, the full errno word is compared
with 115. Equality takes 0x475b210 with low tag 2 and joins success.
Both pass the descriptor by address and EDX=3 to 0x5cf24b0 at
0x5ab3f74. This is registration entry, still short of readiness.

Other sampled negative returns store errno in bits 32..63 with low
word 2, then close once at 0x475b3d4. The exhausted address sentinel
2 at stream+0xc8 routes via 0x5ab3cb8 and 0x5ab4123. Follow both
0x4ece740 and 0x4ece680. The 64-byte allocation holds 0x649e4d8,
48 metadata bytes and the original error at +56. The pointer follows
result tag 2 through the 0x98 copy to connector+0xad8 and the stack
spill at +0x60 before 0x5a6654f. Reporting is inferred.

Test results: [offline.log](offline.log) records 88/88 Rust matches.
Replacing 115 with 114 breaks eight, truncating errno breaks four,
omitting close breaks forty. Positive one, signed minimum, zero errno,
371 and all bits set include synthetic branch probes.

Runtime logs: [frames.log](frames.log) gives state flag, connect return,
errno, import events after connect, helper tag and payload, stop,
then descriptor and interest or outer tag and boxed payload.
[native.txt](native.txt) gives containing half-open FDEs with hashes
and visited ELF VA instructions from connect including stops.

## Reproduce

From repository root on Linux x86-64 with versions in offline.log

~~~sh
q=research/work-items/RE-012-i11360-client-certificate-maps/rpc-connector-errno
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/check.sh" | diff -u "$q/offline.log" -
~~~

Static x86_115 only. Inherit address.py substitutions, supply connect,
errno cell, close success, metadata bytes 0..47, allocation and memcpy.
Standalone Rust oracle, no Cargo dependencies, captured execution,
sockets, compiled identity, normalization, registration or gate claim.
Allocation failures, vtable internals and retry remain open. Next
follow successful registration through pending readiness to the timer.
