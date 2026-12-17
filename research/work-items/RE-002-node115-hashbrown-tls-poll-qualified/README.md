# RE-002. hyper-tls stream poll methods

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Nine complete FDEs have 237/291 equal raw bytes and 231/231 equal
bytes outside 15 unresolved four-byte R_X86_64_PLT32 fields. All
nine differ from the direct [compiler output](bodies.bin). The replay
keeps the zero fields intact. There are no raw matches in this set.

| Method | First FDE | Second FDE | Third FDE | Length | Field offsets |
| --- | --- | --- | --- | ---: | --- |
| poll_read | 0x15cea40 | 0x175ee50 | 0x2e4b540 | 28 | 5, 22 |
| poll_flush | 0x15cea60 | 0x175ee70 | 0x2e4c5b0 | 27 | 18 |
| poll_write | 0x15cea80 | 0x175ee90 | 0x2e4c5d0 | 42 | 5, 33 |

## Evidence

The [AsyncWrite probe](../RE-002-node115-hashbrown-async-write-raw/rows.rs)
uses hyper-tls 0.5.0 and Tokio 1.44.2. Rust 1.95.0 emits a pair
of tables for MaybeHttpsStream. The [comparison](compare_poll.py)
checks both layouts and slot references against the pairs at 0x64008b8,
0x640f598 and 0x64523e8. Each pair describes a 32-byte receiver with
8-byte alignment and has the same drop pointer in both tables. The
second table starts 64 bytes after the first and adds poll_read before
the repeated write methods. The neighbor is_write_vectored agrees
byte for byte in all three pairs. The poll_shutdown extent mismatch
of 79 compiler bytes versus 98 native bytes remains unresolved.

In the compiler sections the first read and write branches refer to
Tokio PollEvented. The native branches go to 0x5cdfa50 and 0x5cdfc90,
respectively. Each TLS path calls a TlsStream::with_context compiler
symbol. The [records](records.json) include the corresponding nine
native destinations and their FDE hashes as observations only. Compiler
symbol names omit hash suffixes. The probe establishes compatible
dispatch roles. Exact upstream versions, native helper identity and
whole-program equivalence remain open.

The replay checks every .text FDE of the three lengths against the
corresponding complete compiler STT_FUNC section. Only the nine
dispatch methods agree outside compiler fields among 312 candidates.
The records pin sorted scores as SHA-256 over compact JSON arrays of
address, raw count, outside count and qualified boolean. Single-byte
mutations fail outside the 60 masked bytes and pass within them.
Deleting any field or comparing without fields fails. Both shorter
and longer extents fail for every function.

## Offline replay

Follow both build profiles in the [dispatch replay](../RE-002-node115-hashbrown-async-write-raw/README.md)
and run the commands below with each fresh `build` directory.
The [offline log](offline.log) retains both comparisons. The replay
only parses ELF files and never executes the node or probe.

```sh
p=research/work-items/RE-002-node115-hashbrown-tls-poll-qualified
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/compare_poll.py" "$build/probe"
```
