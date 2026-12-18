# RE-002 #3929 · Alloy typed transaction hashing

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Five complete function comparisons

| Function | EIP | FDE start | Raw agreement | Open fields |
| --- | --- | --- | --- | --- |
| tx_hash_with_type | 4844 | 0x43296b0 | 786/872 | 22 |
| tx_hash_with_type | 7702 | 0x4329a20 | 783/871 | 22 |
| tx_hash_with_type | 1559 | 0x4329d90 | 783/871 | 22 |
| tx_hash_with_type | 2930 | 0x432a100 | 783/871 | 22 |
| eip2718_encode_with_type | 4844 | 0x432a470 | 492/516 | 6 |

The [original unlinked sections](bodies.bin) agree at 3,627 of 4,001
bytes. All 3,625 bytes outside relocations agree. Two additional zero
bytes agree inside the 94 unresolved four-byte fields. The [records](records.json)
retain the raw differences. The [compiler probe](hash.rs) takes typed
references to public methods in alloy-consensus 2.1.1. Each row comes
from its own compiler symbol and full object section. No observed
operand enters the probe or the candidate bodies. Every row still
falls short of exact byte equality.

## Distinguishing three identical compiler bodies

Each specialized hash first calls its length function and later calls
an encoder. The encoder calls the same length function followed by the
field encoder for the same concrete type. The [checker](compare.py)
recovers this graph from the independent compiler object relocations,
then checks all four native routes. It rejects 12 incorrect pairings.

| EIP | Encoder | Length | Fields |
| --- | --- | --- | --- |
| 4844 | 0x432a470 | 0x142b800 | 0x142aee0 |
| 7702 | 0x43292b0 | 0x1428d10 | 0x1428460 |
| 1559 | 0x43294b0 | 0x142dc20 | 0x142d420 |
| 2930 | 0x43290b0 | 0x14301f0 | 0x142faa0 |

The 4844 encoder takes the type as a parameter. The other three
encoders use `rlp_encode_signed`. The 871-byte sections share an
unlinked body hash, but distinct symbols call distinct typed length
and signed encoding functions. The compiler matches all literal bytes
of the 12 auxiliary anchors including `ruint` encoding at `0x144f4e0`.
Only the five rows in the first table contribute candidates.

The native hashers reference two absorb calls and one squeeze, and
the checked paths and positions include keccak-asm/src/state.rs
at 113:40, alloy-consensus/src/transaction/rlp.rs at 42:13 and 62:9,
and alloy-rlp/src/header.rs at 170:9. The compiler and native BufMut
tables have a 24-byte receiver with alignment eight. Each slot entry in
the records gives its byte offset, compiler length, native length, raw
matching bytes over the common prefix and native address. Of 45 slots,
43 have the same length and two are raw equal. The two slots at offsets
72 and 80 point to a 47-byte local method versus 74 bytes at `0x43bdc90`.
These remain explicit negatives. The allocator ABI probe supplies
symbol references only. No helpers, call destinations, data, native
assembly, allocator or table bytes receive credit.

## Controls and limits

| keccak-asm and sha3-asm pair | Probe codegen units | EIP-4844 | Each other hash |
| --- | --- | --- | --- |
| 0.1.8 | 16 | 872 | 871 |
| 0.1.8 | 1 | 876 | 875 |
| 0.1.9 | 16 | 634 | 633 |
| 0.1.9 | 1 | 638 | 637 |

The 0.1.9 pair emits four backend references instead of the three direct
assembly references. Earlier releases can share code, as the
[REVM probe](../RE-002-node115-tokio-revm-keccak/README.md) also
observes. The comparison supports the selected compiler configuration.
It leaves exact package revisions and the full dependency graph open.
The [offline checks](offline.log) reject one-bit mutations of every
literal byte, each field omission and all five one-byte shifts.

## Offline reproduction

Use Rust and Cargo 1.95.0, cc, GNU ld and readelf, Python 3.12+,
pyelftools 0.33 and Capstone 5.0.7. Prepopulate Cargo's cache for
the lockfiles. Set `c` to a directory with the five pinned crates.io
archives listed in [build.py](build.py), covering ruint 1.20.1 plus
the two pairs above.

```bash
set -eu
p=research/work-items/RE-002-node115-tokio-alloy-hash
b=$(mktemp -d "$PWD/work/alloy-hash.XXXXXXXX")
for k in first second; do
  python3 -B "$p/build.py" --archives "$c" --target-dir "$b/$k"
  python3 -B "$p/compare.py" --target-dir "$b/$k"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [linker wrapper](capture.py) retains the ThinLTO objects. GNU
`ld -r` collects the reference graph. Two clean builds produced
identical objects and [provenance](local.json). Ordinary replay
verifies deterministic comparisons. Add `--strict-local` to require
the same build hashes and filenames. Neither probe nor node is run.

Upstream licenses are retained for [Alloy](ALLOY-LICENSE-APACHE),
[ruint](RUINT-LICENSE-MIT), [keccak-asm](KECCAK-ASM-LICENSE) and
[Rust](RUST-LICENSE-MIT).
