# RE-012 #3927 runtime read-only data

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [relocation audit](../RE-012-i3927-relocation-audit/README.md) at
ba03754f222 identified 28 uncovered addresses in `.rodata` among 853
compared functions. Can independent source values and compiler output
account for them? Static analysis only. No captured executable was run.

## Observations

[records.json](records.json) binds each operand to a complete FDE, its
instruction bytes and the hash of its input. [objects.bin](objects.bin)
contains 932 bytes from 30 disjoint objects in ascending address order.
All bytes match with no masking. The [shard](../../data-windows/fp-node-runtime-read-only.json)
accounts for each byte once.

| Inputs | Objects | Bytes |
| --- | ---: | ---: |
| Text from reconstructed Rust sources | 10 | 169 |
| Packed Rust format templates and Display error | 5 | 373 |
| Numeric constants and lookup tables | 5 | 88 |
| Quorum addresses in two BTreeSet constructors | 5 | 100 |
| Peer rejection lengths, labels and signed offsets | 5 | 202 |

The CLI validator copies the 26-byte error string with two 16-byte loads.
The PC32 addends of -4 and 6 land at the beginning and ten bytes in.
The stream writer stores 47 for its 23-byte warning, consistent with a
tagged Rust formatting length. Each address is confirmed independently
by the signed displacement at the audited operand. Capstone 5.0.7 reports
a two-byte displacement on two SSE forms. GNU objdump and the encoded
instruction ends show a four-byte RIP displacement on both. The verifier
checks those four bytes against the decoded value and the destination.

## Two copies of the admission messages

The [handler reconstruction](../RE-012-node115-connection-limits/README.md)
and the [Display formatter](../RE-012-node115-peer-reject-display/README.md)
agree on three labels of 17, 23 and 31 bytes. Both handlers load the
lengths at 0x606f30 and pointers at 0x644b090. Their loader relocations
resolve to adjacent strings beginning at 0x60582b. Reusing those pointers
for Display produces the wrong displacements at 0x93c6a0. The formatter
uses a second contiguous copy beginning at 0x93ac73. The verifier builds
the signed offsets from this placement and the three Rust lengths,
then compares all three cells. The formatter has its own lengths at
0x93c688. No bytes are claimed for the dynamic pointer slots.

The two label blocks and the handler length array add 166 bytes to the
766 bytes directly referenced by the 853 bodies. The two connection
handlers still lack matched bodies. Their four address references do
not establish code identity.

## Source interpretation and limits

[probe.rs](probe.rs) compiles to a relocatable object. The verifier reads
its symbols and PC32 references without executing it. The two reachability
polls use separate copies of one panic template. The log and channel
templates occupy compiler string symbols, including their terminators.
The Display error comes from the Rust 1.95.0 implementation of to_string.

The 16-byte load at 0x2ae1360+0x12e agrees with the two default windows,
maximum frame size and header limit in the [locked info-server dependency](../RE-012-node115-info-server-serve-poll/harness/Cargo.lock)
Hyper 0.14.29. Its checksum and source constants are in the log.
The adjacent send buffer value is 400 KiB. The identical window sizes
cannot establish their field order. The remaining numeric interpretations
follow the [streaming sum](../RE-012-node115-evm-kvs-page-loop/harness/src/bin/evm-pages.rs),
[profile duration](../RE-012-node115-agy-runtime-batch4/harness/server.rs),
[chain rates](../RE-012-i3927-node-runtime-dec24-wave30/harness/src/tracker.rs)
and [latency construction](../RE-001-node115-driver-timing/timing.rs).
The five 20-byte addresses come from [the quorum model](../RE-012-node115-agy-runtime-batch1/model/src/lib.rs).
Some prior source constants were originally inferred from #115. This
comparison establishes their extent and placement, without proving
original type names or a complete independent link.

All 940 read-only addresses in this audit intersect registered data.
Five addresses in `.data` and 34 in `.data.rel.ro` still lack windows.
This says nothing about other functions or unreferenced data. No gate changes.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.14.10, rustc 1.95.0 and Capstone 5.0.7.
The b13124b6db snapshot with this change passes the byte comparison and
the altered-input tests below.

Proof of change: [The previous report](../RE-012-i3927-relocation-audit/refresh.log)
shows 912 covered read-only addresses. The [fresh report](offline.log)
shows 940 with no changes to function coverage.

Runtime logs: [Offline output including the failed placement and corrected comparison](offline.log).

```sh
P=research/work-items/RE-012-i3927-runtime-read-only
python3 -B "$P/verify.py"
python3 -B -m unittest -v tests.test_node_runtime_read_only_115
python3 -B research/work-items/RE-012-i3927-relocation-audit/verify.py --list
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
