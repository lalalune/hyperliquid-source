# RE-012 #11360 | Does next_ip preserve snapshot order on refill?

Node runtime / transport, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 2ad4c34ea5eb3990afbdd576fbf28a3dc9d1c94e.

## Evidence

Change types: non-ui

Proof of change: rpc-peer-draw stopped at depletion. Starting from its
elapsed poll fixture with an empty ring, interpret the empty shuffle,
diagnostic construction, refill and second shuffle continuously. The
[ELF VA trace](native.txt) gives two relocation resolutions, half-open
FDE ranges with SHA-256, then visited instructions in address order.

0x5a85458 takes the zero-length arm. 0x5a852e0 resets the head even if
the old one was at the last slot. 0x5a85301 passes the ring, pointer
at snapshot+8 and end computed from snapshot+16 to
[0x57bb960,0x57bbd82). For retained capacity, nine or more separated
words can reach 0x57bbb90, which copies eight words per iteration and
leaves one to eight for 0x57bbbb0. Length commits at 0x57bbd1b.
The second shuffle reads those same slots without reinjection.

Test results: [offline.log](offline.log) records compiler, source hash
and checks. 147 nonempty cases agree with the existing Rust next_ip
on selection, entire logical remainder and buffered word consumption.
Three zero-root cases agree only on absence of a selection and draws.
**Control flow differs**. Rust exposes None. The interpreted caller
reaches 0x5a8531c again, so treating None as a terminal target return
would be incorrect. No claim about reachability from real configuration.

Runtime logs: [frames.log](frames.log) columns are root count, capacity,
prior head, initial word, stop VA, final u32 cursor, optional selected
word and remainder. refill.py defines synthetic snapshots including
duplicates, extreme values and spare capacity. It checks reset, copy,
head, length and untouched padding. Reversing only the Rust snapshot
fails on identical target rows.

## Reproduce

From repository root on Linux x86-64

~~~sh
q=research/work-items/RE-012-i11360-client-certificate-maps/rpc-peer-refill
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/check.sh" | diff -u "$q/offline.log" -
~~~

check.sh builds unchanged selection methods from
src/node-runtime/src/peer_sync/candidates.rs in a two-field Rust fixture
once plus a mutant, no Cargo dependencies. Static x86_115 only. Inherit
rpc-peer-shuffle poll setup and initialized TLS substitution. Skip two
alignment nops, provide zero diagnostic state, zero 12-byte indirect
result and a no-op sink. No logging implementation, allocation, live
traffic, compiled byte match, masks, registration or gate claimed.
Baseline make doctor and make verify passed. make catalogue-check found
stale research/catalogue/components.json. Next trace the selected word
into connector setup at 0x5a856d1.
