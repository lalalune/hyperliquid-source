# RE-002 #3929 · Length of the signed EIP-4844 transaction

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## One complete FDE at 0x17171a0

The [compiler output](bodies.bin) for alloy-consensus 2.1.1
`<TxEip4844 as RlpEcdsaEncodableTx>::eip2718_encoded_length`
agrees in 310 of 338 raw bytes. All 310 literal bytes agree. Seven
unresolved four-byte fields remain. The [records](records.json)
preserve their original offsets and the raw comparison. No target
operand enters the build or the unlinked body.

The [probe](hash.rs) holds typed EIP-4844 and EIP-7702 function
pointers. Both emit the same unlinked bytes for the EIP-2718 length
function. Their first relocation refers to different typed field
length functions. The node's GOT slot `0x64df900` points to
`0x142b800`, where the EIP-4844 field length body agrees in all
literal bytes. The EIP-7702 field length method instead matches
`0x1428d10`. The three overflow locations agree on source path
suffix and line and column.

| Offset | Node reference | Observation |
| --- | --- | --- |
| 6 | 0x64df900 | Field length at 0x142b800 |
| 302 | 0x640cda8 | alloy-consensus/src/transaction/rlp.rs at 42:13 |
| 308 | 0x64df520 | panic_const_add_overflow candidate at 0x1681da0 |
| 315 | 0x640d1a8 | alloy-rlp/src/header.rs at 170:9 |
| 321 | 0x64df520 | Same overflow slot |
| 328 | 0x640cdc0 | alloy-consensus/src/transaction/rlp.rs at 62:9 |
| 334 | 0x64df520 | Same overflow slot |

The [checker](compare.py) verifies all 76 FDEs of size 338.
Only this one agrees at every literal byte. Controls reject 310
individual one-bit mutations, seven missing fields, a one-byte shift
and an EIP-7702 assignment.

## Neighbor and release controls

The 1,232-byte native caller `0x1717300` calls this helper at
offset 32, stores tag 3 at offset 101, then calls the EIP-4844
length and field encoder through the GOT. Every checked configuration
produces a shorter hash caller. None receives credit. The inner RLP
length function has only 316 bytes in all four builds.

| bytes release | Codegen units | EIP-2718 length | Hash caller |
| --- | --- | --- | --- |
| 1.11.1 | 16 | 338 | 1,147 |
| 1.11.1 | 1 | 338 | 1,123 |
| 1.12.2 | 16 | 338 | 1,123 |
| 1.12.2 | 1 | 338 | 1,106 |

Neither the exact dependency release nor the original calling trait
can be inferred from the length helper alone. The hash callers, GOT
slots, targets, overflow functions and metadata remain outside this
comparison.

## Offline reproduction

Use Rust and Cargo 1.95.0, cc, GNU ld and readelf, Python 3.12+,
pyelftools 0.33 and Capstone 5.0.7. Prepopulate Cargo's cache for
both lockfiles. Set `c` to the directory of pinned crates.io
archives `ruint-1.20.1.crate`, `keccak-asm-0.1.8.crate` and
`sha3-asm-0.1.8.crate`. [build.py](build.py) verifies their digests.

```bash
set -eu
p=research/work-items/RE-002-node115-tokio-alloy-length
b=$(mktemp -d "$PWD/work/alloy-length.XXXXXXXX")
for k in first second; do
  python3 -B "$p/build.py" --archives "$c" --target-dir "$b/$k"
  python3 -B "$p/compare.py" --target-dir "$b/$k"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [linker wrapper](capture.py) saves the unmodified ThinLTO
objects. GNU `ld -r` collects the reference graph. Neither the
probe nor node is run. The [offline log](offline.log) records two
clean builds with identical objects and [metadata](local.json).
Use `--strict-local` to require the same build hashes during replay.

Upstream licenses are retained for [Alloy](ALLOY-LICENSE-APACHE),
[bytes](BYTES-LICENSE), [ruint](RUINT-LICENSE-MIT),
[keccak-asm](KECCAK-ASM-LICENSE) and [Rust](RUST-LICENSE-MIT).
