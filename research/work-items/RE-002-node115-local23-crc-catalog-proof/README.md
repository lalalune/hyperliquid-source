# RE-002 #3929 · crc-catalog and the inflate checksum dispatch

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `6670d3d45ec602add82c776f12ab49f3c804f210`. Foundation, vendored-crates.
All addresses are unrebased ELF virtual addresses. Scope is this packet only.

Can a complete CRC-32 table identify the Rust dependency in this node?
**Each matching table has a demonstrated native consumer.** The ISO-HDLC
candidate used in the vendored Alloy source occurs only in widened form.
The new evidence connects the inflate output check to that widened table
and separates the three native uses across all twelve width-32 models.

## Source hypothesis

Under `src/node115-db/vendor`, `crc-catalog-2.5.0/Cargo.toml` identifies
MIT OR Apache-2.0 source. The local `crc-3.4.0/Cargo.lock` records 2.4.0.
The packaged `alloy-eip2124-0.2.0/Cargo.lock` separately records crc 3.2.1
and crc-catalog 2.4.0. These are package-local records. No resolved node
graph or build is assumed. Alloy's `src/forkid.rs` selects ISO-HDLC on
genesis bytes and emits big-endian bytes. The locally available crc 3.4.0
default Table<1> provides the comparison layout, one lane of 256 u32s.
The verifier independently generates lanes from 2.5.0 parameters, checks
each on ASCII 123456789 against its catalog check value, then counts full
little-endian u32 and zero-extended u64 arrays anywhere in the ELF.

## Observations and attribution

Twelve checks pass. Nine distinct lanes yield just three occurrences.
RIP-relative references and consuming instructions are in `offline.log`.

| Shared model parameters for the lane | Address and stride | Evidence of use |
|---|---|---|
| BZIP2, CKSUM, MPEG-2 | .data 0x64feea0, 4 | bzip2 add_pair_to_block 0x630c598 loads r8. The loop shifts the accumulator left eight and indexes by high byte XOR repeated character. |
| ISCSI | .rodata 0x97dae0, 4 | RocksDB ExtendImpl 0x61c21ef loads rsi. At 0x61c2207 the low XOR byte selects a dword after a right shift of the accumulator. |
| ISO-HDLC, JAMCRC | .rodata 0x986340, 8 | crc32_z 0x630543f loads rsi. At 0x6305460 the XOR uses a qword at rsi + rax * 8. |

The earlier zlib CRC table packet established the third table and local
references. Following the caller upstream resolves which checksum applies
at the inflate exit. Field names below are inferred from the linked inflate
body and the analogous UPDATE_CHECK and inf_leave code in the independent
`libz-sys-1.1.33/src/zlib/inflate.c`. The comparison build uses 1.1.22.

* At 0x6305fb6 EDX gets the saved output capacity less [r12+0x20].
  The update requires [r15+0x10] bit 2 and nonzero output length.
* At 0x6306068 RSI gets next_out ([r12+0x18]) minus the zero-extended
  length. RDI takes the running check at [r15+0x20]. Nonzero flags
  [r15+0x18] select call 0x6306086 to crc32 0x63055c0. Zero selects
  0x63060a8 to adler32 0x6305400. Both paths store RAX at [r15+0x20]
  and [r12+0x60] (stream adler) starting at 0x6306094.
* The CRC wrapper zero-extends EDX and tail-jumps to 0x6305410. A null
  buffer returns zero. For a non-null buffer the initial low word is
  complemented (32 bits) and the return XOR is 0xffffffff. This selects
  ISO-HDLC semantics for a zero starting checksum, distinguishing JAMCRC
  despite identical table data.

The verifier uses the two dep-native-libraries shards and existing independent
linked-code.bin files from RE-002-node115-{bzip2-stream-link,
rocksdb-snappy-source-link,zlib-source-link}. It checks source and target
body SHA-256 separately and recomputes raw differences without masks.
Six existing windows agree on 10,196/10,196 bytes. Changing only the
0x6306086 rel32 in memory to select the real Adler sibling is rejected
by the edge check independently of whole-file hashes.

## Replay and limits

Python 3.12.14 with pyelftools 0.33, GNU objdump 2.47.20260726 for manual
inspection (`-Mintel -d` with bounded start/stop addresses). Static only.

```sh
python3 -B research/work-items/RE-002-node115-local23-crc-catalog-proof/verify.py >work/recheck
diff -u research/work-items/RE-002-node115-local23-crc-catalog-proof/offline.log work/recheck
```

No new coverage or gate credit. Native consumers do not exclude shared
data, eliminated constants or alternative implementations. Neither Rust
version is verified in #115. A distinct caller performing genesis or fork
updates with the expected byte order would be needed to advance that
hypothesis. No target execution or new dependency build was performed.
