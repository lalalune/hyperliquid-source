# RE-009 #3923 · ABCI catch-up digest quorum line

Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 161555ec2064360c29b6227736f9cbda0584bade plus
[writer replacement](../RE-009-node115-abci-writer-replacement/).
All addresses are original ELF VAs. Static only. No gate or registry changes.

## Evidence

The [framer survey](../RE-008-framer-writer-names-115/) tied the catch-up
loop to the digest quorum writer. The loop at 0x2d2499b..0x2d249c2
moves two 16-byte chunks from +72 and +88 of each 104-byte input to
rsp+0xc0..df, then the qword at +0 to rsp+0xe0. At 0x2d24b12 it passes
rsp+0xc0 in rdx. The 388-byte line writer 0x25f4be0 saves rdx in rbx,
sets rdi from rbx at 0x25f4c2b and calls 0x28b5950 at 0x25f4c2e.
The earlier [line writer](../RE-012-node115-json-line-writer/) probe
used a different record. Its caller and the target's call displacement
establish the edge. Its sample type does not identify this payload.

The [Rust probe](quorum.rs) uses u64 and primitive_types::H256.
The derived serializer visits height before d. Rust lays out the digest
at +0 and the height at +32. In the target 0x28b5987 selects +32,
0x28b598b loads the six bytes at 0x5ff124, and 0x28b599c calls the
integer field writer. The second key is the byte at 0x5fec4d and the
value pointer is the base. The helper passes 32 input bytes and 66
output bytes to 0x26310e0. This supports a fixed-width hex digest.
These Rust type names are inferred and their uniqueness is unproved.

## Comparison

The [previous same-length candidate](../RE-002-i3929-harness-same-extent-wave2/)
is alloy_eip2930. It disagrees at offsets 58, 72 and 106 outside RELA,
the value offset and the two key lengths. [compiled.json](compiled.json)
retains that negative comparison. The new 281-byte STT_FUNC spans the
complete 0x28b5950..0x28b5a69 FDE. The object and native FDE at
0xd66fe8 agree from the range through all CFI instructions. No LSDA
augmentation. CIE identity remains open.

One new comparison, zero raw-equal bodies, one relocation-qualified.
253/281 raw, 253/253 outside seven four-byte fields with addend −4.
Two PC32 keys, four PLT32 calls and one GOTPCREL syntax error reference
use the recorded #115 addresses. Placement checks 281/281 bytes.
The two reserve calls use 0x231e050. The syntax slot 0x64e0b08 resolves
to 0x5c54800. The field writers reach decimal conversion 0x25fba40 and
hex serialization 0x26310e0. Of 94 same-length FDEs, 0x537d7b0 also
fits the masked bytes, with different calls and literal addresses.
It is outside this lane and receives no credit here.

The same build emits fields of 361 and 311 bytes against 492 and 430.
The verifier checks separate [height](../RE-002-i3929-wave20-serde-peer-relocations/)
and [digest](../RE-010-alt-action-serializers/) witnesses, respectively
previously placed and relocation-qualified. These do not prove a joint
build. The top-level registry already holds the unmatched candidate.
A second entry in the ABCI shard would overlap it. No replacement or
additional counted bytes here. Next, test the two field bodies together
with shared decimal and hex formatting in the same build.

## Reproduce

Run at repository root on Linux x86-64 with Python 3.12, Capstone,
rustc 1.95.0, LLVM 22.1.2 and cached locked dependencies. The existing
[L4 harness](../RE-006-i3921-l4-snapshot-serialize/harness/) supplies
serde 1.0.229, serde_json 1.0.154, primitive-types 0.12.2 and jemalloc.
No captured executable or probe runs. ThinLTO links into temporary
directories under work/ to retain the compiler objects. The second
serializer and vector reservation provide additional generic users.

```sh
p=research/work-items/RE-009-node115-abci-quorum-line
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --target artifacts/node/115/hl-node >work/q16.log
cmp "$p/offline.log" work/q16.log
```

[Offline results](offline.log) include two builds, one opcode mutation,
each displacement changed independently and a rebuilt same-length key
change from d to x. The last has identical object code and fails only
when reading the literal data.
