# RE-012 #11360 | What does an expired abci_stream dial return?

Transport and peer selection, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 8bbde7efeb9677b740f90b961163a38801efddc0.

## Evidence

Change types: non-ui

Proof of change: rpc-connector-expiry stopped after descriptor cleanup.
Continue at ELF VA 0x5a67157 through 0x5aa9050. The even argument
selects formatting with descriptor 0x4326d0 and dial+0xa00. Supply
a synthetic string triple. 0x4ece230 and 0x4ece2a0 construct an
80-byte owner with table 0x649e478, 48 metadata bytes and the triple.
Allocation failure reaches 0x4ece326 with alignment 8 and size 80.

On success the nested descriptor 0x4369e3 at 0x5a67421 pairs the
selected peer at dial+20 with this same owner. Under the zero global
branch, after the warning, 0x5a67454 dispatches via the first table
entry to 0x4ecddc0. With metadata discriminant unequal to 2 this
releases nonzero text capacity before the box, then 0x5a67456
selects tag 3 and byte 52. The common stores at 0x5a68556 write
both to the peer caller's buffer. Dial+0x1d becomes 1 before ret.

Test results: 64/64 comparisons to standalone Rust. [offline.log](offline.log)
includes compiler and interpreter versions and three altered-model checks.
[frames.log](frames.log) starts with state, connect return, capacity,
length, repeated metadata byte and allocation failure. Events precede
alignment/size on failure or table, capacity, length, tag, byte and
dial bytes +0xf91/+0xf92/+0xf98/+0x1d on success.

Runtime logs: [native.txt](native.txt) records RELATIVE bindings,
descriptor bytes, half-open FDE hashes and instruction bytes for the
continuation including the allocation error stop. Earlier setup uses
the sibling expiry packet. No captured execution or real I/O.

## Reproduce

From repository root on Linux x86-64

~~~sh
q=research/work-items/RE-012-i11360-client-certificate-maps/rpc-connector-timeout-result
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/check.sh" | diff -u "$q/offline.log" -
~~~

Synthetic format outputs (including empty boundary probes), allocation,
metadata, clock, copy, logging and release calls. No claim about rendered
text, unwind, inactive payload bytes, metadata tag 2 or nonzero globals.
No Cargo dependencies, compiled comparison, masks, registry or gate.
Next follow the return to 0x5a856d6 and test the caller's retry decision.
