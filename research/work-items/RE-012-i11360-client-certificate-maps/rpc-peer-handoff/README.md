# RE-012 #11360 | From depleted peer queue to connector timeout

Node runtime / transport, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 6159b141f2d2cd71ad6beaef0f277611cc883553.

## Evidence

Change types: non-ui

Proof of change: rpc-peer-refill stopped after dequeue. The outbound
candidates and NV worker packets identified the following setup statically.
Here one interpreter state carries the selected IP from snapshot through
shuffle, shared record update, direct connector call and two copies.
The Rust side takes the selection from the previous packet's unchanged
next_ip methods and predicts the observable fields in handoff.rs.

[Native records](native.txt) give diagnostic slots, raw table/constants
and labels, half-open FDEs with SHA-256, then instruction bytes by ELF VA
including the three stop addresses. On the fast path the compare-exchanges
at 0x5a85659 and 0x5a85671 bracket a zero byte at shared+88 followed by
the IP at +89. The call at 0x5a856d1 passes outer+0x2b0 as RSI. State
zero indexes 0x939598 into 0x5a64af3. Connector+0x1a retains the chain
byte. The IP at +0x1a8 and three bytes at +0x1b7 travel via +0x520
to stack+0x1a68, where their relative offsets are 0x170 and 0x17f.
The labels resolve to abci_stream and gossip_server_connect_to_peer.
At 0x5a64b25 the first flag selects 5.0 or 60.0, independent of the
second flag. The third byte is one. Interpret the first two as send_abci
and split per the outbound packet. These are internal fields, with no
wire encoding claim.

Test results: [offline.log](offline.log) shows 192 Rust comparisons.
48 reach 0x5a64d01 before the clock call, 24 per timeout. 96 start
locked and stop at 0x5a86af1 before the record write. 48 inject lock
byte 2 just before release and stop at 0x5a86b04 after the write.
Exchanging the flags in Rust fails on identical interpreted rows.

Runtime logs: [frames.log](frames.log) gives first word, chain, state
flag, split, initial lock, injected lock (zero means unchanged), cursor,
selection, then shared IP if written. Rows end with a slow-path name
or chain, staged IP, three bytes and binary64 timeout bits. Chain 255
and state one are synthetic layout probes. No claim that the live
caller supplies them or that injected lock changes occur in practice.

## Reproduce

From Linux x86-64 repository root

~~~sh
q=research/work-items/RE-012-i11360-client-certificate-maps/rpc-peer-handoff
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/check.sh" | diff -u "$q/offline.log" -
~~~

Inherit the refill fixture, TLS and diagnostic substitutions, and skipped
alignment nops. Supply synthetic shared/context pointers and outer flags
after pop. Model only the two memcpy calls by byte copies at the verified
GLIBC slot. Static x86_115, standalone Rust once plus mutant, no external
crates, captured execution, concurrency, slow helpers, timeout expiry,
networking, code identity, masks, registration or gate. Next trace the
two time samples and timeout conversion starting at 0x5a64d01.
