# RE-012 #11360 | Which IPv4 endpoint does the peer refresh pass to connect?

Transport and node runtime, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2548534dbbe86b09b64f359715b0efd4862bd3a1.

## Evidence

Change types: non-ui

Proof of change: rpc-connector-clock stopped before timer and peer
assembly. The #3911 client-connect replay scripted the socket helper
on a different caller. Here a single interpreter state runs from a
one-root refill through 0x5a856d1, 0x5a664eb and 0x5ab3f17 into
0x475b2e0 up to the connect import at 0x475b38b.

The zero word at 0x5a64c1a becomes both selector and initial poll
state. A 0x70 timer prefix and 0x4e0 payload travel together through
two 0x550 copies. At connector+0xc0d the selector indexes 0x93c64c
via 0x5a6648f. The zero state at +0xc0e dispatches to 0x5a64f60.
The tag, IPv4 octets and port at +0xa90 survive at +0xc18 and in
the stream owner's saved copy at +0x20. Slot 0x64e7788 resolves to
the socket helper. It requests (2, 0x80801, 0), rotates the u16 at
0x475b356 and passes 16 bytes. For root 0x04030201 the saved prefix
000001020304a10f becomes 02000fa1010203040000000000000000.
This identifies port 4001 specifically on this outbound path.

Test results: [offline.log](offline.log) gives 336/336 Rust matches.
48 use the original selector across four IP words, three chain bytes
and both values of each greeting flag. The other 288 inject indices
1 through 6 at stack+0x1a68+0x17d before assembly to distinguish
adjacent ports. These are table probes only. Substituting 4002 for
4001 breaks all 48 original cases. Little-endian port output breaks
all 336.

Runtime logs: [frames.log](frames.log) lists root, chain, flags,
selector probe (0 unchanged), deadline seconds and nanoseconds, four
bytes at +0xc08, saved prefix and Linux address. [native.txt](native.txt)
contains table bytes, half-open FDEs with hashes, ELF VA instructions
from dequeue onward including substituted FS reads, socket and stop.

## Reproduce

From Linux x86-64 repository root with tools in offline.log

~~~sh
q=research/work-items/RE-012-i11360-client-certificate-maps/rpc-connector-sockaddr
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/check.sh" | diff -u "$q/offline.log" -
~~~

Inherit refill and handoff substitutions. Supply clock pairs (17,123)
and (31,123), context tag zero, byte copies for memcpy, TLS state 1
with both budget bytes 1, and synthetic descriptor 37. Static x86_115
and standalone Rust plus two mutants. No sockets, captured execution,
network traffic, full function comparisons, masks, registry or gates.
Next trace scripted pending versus ordinary connect errors into this
specific caller's retry path.
