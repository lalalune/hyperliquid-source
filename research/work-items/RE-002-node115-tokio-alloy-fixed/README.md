# RE-002 #3929 · Alloy transaction hashing with fixed EIP tags

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Eight complete FDEs for RlpEcdsaEncodableTx::tx_hash

| Native start | EIP | Encoded tag | BufMut table | Equal raw bytes of 1,253 |
| --- | --- | --- | --- | --- |
| 0x16d8c50 | 2930 | 1 | 0x640a6f0 | 1,130 |
| 0x174bed0 | 1559 | 2 | 0x640e978 | 1,125 |
| 0x1768190 | 7702 | 4 | 0x6410290 | 1,129 |
| 0x1769d00 | 1559 | 2 | 0x64104b0 | 1,129 |
| 0x29886c0 | 2930 | 1 | 0x6443500 | 1,121 |
| 0x2988bb0 | 1559 | 2 | 0x6443500 | 1,121 |
| 0x4e2c7a0 | 2930 | 1 | 0x649d658 | 1,123 |
| 0x59fb820 | 1559 | 2 | 0x64b7ae0 | 1,147 |

The [original ThinLTO sections](bodies.bin) agree in 9,025 of 10,024
raw bytes. All 8,936 bytes outside relocations match. The other 89
equal bytes occur inside 272 open four-byte fields. No target operand
enters any compiler input. None of these eight bodies is byte exact.

## Identifying copies

The [probe](hash.rs) references public methods of alloy-consensus
2.1.1 from seven independently compiled Rust consumers. Their names
are arbitrary. Neither their package boundaries nor their names
are claims about the node. Each candidate has a discrete symbol in a
separate compiler object from one ThinLTO link. The static reference
to each hash resolves through the compiler's relocation graph to two
calls to the expected typed length method and one to its field encoder.

Of 18 node FDEs of this size, three match the EIP-2930 literal bytes,
four match EIP-1559 and one matches EIP-7702. All four compiler types
including the EIP-4844 control differ only in the literal at offset 393,
where the transaction type is stored. There are three distinct unlinked
body digests among the eight candidates. No same-type copy can be
distinguished by literal bytes alone.

The [checker](compare.py) verifies each native dispatch independently.
It checks the encoder calls, the source positions for the overflow paths,
two absorb calls and one squeeze, and the 45 function slots of each
BufMut table. The separate references to `put_slice` and `put_i8`
must agree with those table slots in the object and in the node.
The combination of native table and type distinguishes each occurrence.
Each table holds 22 distinct native function addresses. The [records](records.json)
list each slot by byte offset, native address, length, raw equal count
and non-relocation byte count. Every slot matches outside its relocations.
Sixteen auxiliary comparisons cover 13 additional native function starts
for encoding, length and reservation. No auxiliary methods, allocator
implementation, data, call targets or linked fields receive byte credit.

## Release controls

| bytes crate | 16 codegen units | 1 codegen unit | put_i8 at 16 units |
| --- | --- | --- | --- |
| 1.11.1 | 1,253 | 1,245 | 74 |
| 1.12.1 | 1,253 | 1,245 | 74 |
| 1.12.2 | 1,213 | 1,228 | 47 |

At 16 codegen units the first two releases produce identical hash
sections and field layouts. Both pass the table checks. The 1.12.2
hash bodies contain one `RawVec::grow_one` call and one
`do_reserve_and_handle` call where the others have two reserve
calls. The associated byte writer shrinks from 74 to 47 bytes.
These observations constrain the dependency choice without identifying
its exact revision. The [dynamic-type comparison](../RE-002-node115-tokio-alloy-hash/README.md)
retains its earlier 47-byte writer negative at a different table.

The ninth, EIP-4844 compiler body has 1,253 bytes. The [previously
identified callers](../RE-002-node115-alloy-signed-eip4844-hash/README.md)
lead to 1,232, 1,254, 1,386 and 1,386-byte functions. They remain
excluded from this packet. Tests reject all 24 wrong-tag substitutions,
8,936 one-bit literal mutations, 272 field omissions and eight shifts.

## Offline reproduction

Use Rust and Cargo 1.95.0, cc, GNU ld and readelf, Python 3.12+,
pyelftools 0.33 and Capstone 5.0.7. Prepopulate Cargo's cache for
the three lockfiles. Set `c` to a directory containing the crates.io
archives `ruint-1.20.1.crate`, `keccak-asm-0.1.8.crate` and
`sha3-asm-0.1.8.crate`. [build.py](build.py) pins their digests.

```bash
set -eu
p=research/work-items/RE-002-node115-tokio-alloy-fixed
b=$(mktemp -d "$PWD/work/alloy-fixed.XXXXXXXX")
for k in first second; do
  python3 -B "$p/build.py" --archives "$c" --target-dir "$b/$k"
  python3 -B "$p/compare.py" --target-dir "$b/$k"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [linker wrapper](capture.py) captures compiler objects. GNU `ld -r`
collects the reference graph. Neither the probe nor the node is run.
The [offline log](offline.log) records two clean builds with identical
object files and [build metadata](local.json). Add `--strict-local` to
require the same object names and build hashes during replay.

Upstream licenses are retained for [Alloy](ALLOY-LICENSE-APACHE),
[bytes](BYTES-LICENSE), [ruint](RUINT-LICENSE-MIT),
[keccak-asm](KECCAK-ASM-LICENSE) and [Rust](RUST-LICENSE-MIT).
