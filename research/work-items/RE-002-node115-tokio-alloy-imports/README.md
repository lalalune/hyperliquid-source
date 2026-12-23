# RE-002 #3929 · ThinLTO imports in Alloy transaction hashing

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Native start | EIP | RlpEcdsaEncodableTx method | BufMut table | Equal raw bytes |
| --- | --- | --- | --- | --- |
| 0x172e280 | 7702 | tx_hash | 0x640dbd8 | 1,253 / 1,389 |
| 0x29890a0 | 7702 | tx_hash | 0x6443500 | 1,249 / 1,389 |
| 0x59fb2b0 | 7702 | tx_hash | 0x64b7ae0 | 1,276 / 1,389 |
| 0x2987e90 | 4844 | tx_hash_with_type | 0x6443500 | 1,246 / 1,386 |
| 0x59fad40 | 4844 | tx_hash_with_type | 0x64b7ae0 | 1,272 / 1,386 |

The [compiler sections](bodies.bin) agree in 6,296 of 6,939 raw bytes,
including all 6,219 bytes outside ELF relocations. Each FDE has 36
unresolved four-byte operands. The other 77 equal bytes lie inside
those fields. No target operand enters the build and no complete body
is byte exact. These five FDEs are distinct from the [shorter
variants](../RE-002-node115-tokio-alloy-fixed/README.md).

## Reproducing the extra reserve calls

The [probe](hash.rs) takes pointers to public methods of
alloy-consensus 2.1.1 in six separately compiled Rust libraries.
Each of the five comparisons uses a distinct symbol and object
from a single ThinLTO link. There are two distinct body hashes.
Library names, boundaries and compiler options are experiments.
Neither the original graph nor the original compiler flags are known.

For EIP-4844, both RlpEcdsaEncodableTx::tx_hash and
TxHashable::tx_hash produce 14-byte wrappers that call one specialized
tx_hash_with_type body per consumer. The compiler stores the constant
tag in the body. The comparison identifies that specialization.
It cannot distinguish the calling traits. The [earlier caller
evidence](../RE-002-node115-alloy-signed-eip4844-hash/README.md)
is independently checked at four 77-byte OnceLock functions.
The functions at 0x22f3730 and 0x22f94a0 call 0x2987e90.
Those at 0x5b08420 and 0x5b09b80 call 0x59fad40. All four
load the signature address at displacement 0xd0 and call at offset 37.

| bytes crate | ThinLTO import limit | tx_hash | specialized helper | reserve calls |
| --- | --- | --- | --- | --- |
| 1.11.1 | 200 | 1,389 | 1,386 | 4 |
| 1.11.1 | default | 1,253 | 1,250 | 2 |
| 1.12.1 | 200 | 1,389 | 1,386 | 4 |
| 1.12.1 | default | 1,253 | 1,250 | 2 |
| 1.12.2 | 200 | 1,286 | 1,283 | 1 |
| 1.12.2 | default | 1,213 | 1,210 | 1 |

The first two releases produce identical compared sections and
relocation layouts at `-Cllvm-args=-import-instr-limit=200`.
Both pass the dispatch checks. The exact release is unresolved.
The EIP-2930 control in the same link remains 1,253 bytes on both
releases and 1,213 bytes on 1.12.2. The two blob-only consumers
emit an unused TxEip7702 import warning in each configuration.

## Attribution and negative tests

The [checker](compare.py) searches all eight 1,389-byte FDEs
and twelve 1,386-byte FDEs. Three and two respectively match
outside relocations. For each size the wrong transaction type
differs only in the tag at offset 395. It is 3 for EIP-4844 and
4 for EIP-7702. Equal tags cannot distinguish copies.

The [records](records.json) bind each copy to its type and native
BufMut table. The checker compares all 45 slots per table, including
the direct references to put_slice and put_i8. Each table has 22
distinct method addresses. Ten helper comparisons at eight addresses
corroborate the length, field encoder, integer and reserve calls.
The observed calls, tables, linked operands, auxiliary functions and
allocator receive no separate byte credit. The checker rejects
6,219 one-bit literal mutations, 180 omitted fields, five shifted
windows and five wrong-type substitutions.

## Offline reproduction

Use Rust and Cargo 1.95.0, cc, GNU ld and readelf, Python 3.12+,
pyelftools 0.33 and Capstone 5.0.7. Prepopulate Cargo's cache for
the three lockfiles. Set `c` to a directory containing the crates.io
archives `ruint-1.20.1.crate`, `keccak-asm-0.1.8.crate` and
`sha3-asm-0.1.8.crate`. [build.py](build.py) pins their digests.

```bash
set -eu
p=research/work-items/RE-002-node115-tokio-alloy-imports
b=$(mktemp -d "$PWD/work/alloy-imports.XXXXXXXX")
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
