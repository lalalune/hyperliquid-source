# RE-005 #3912 · Does the envelope select compact payloads and special encoders?

Scope is `action-wire` on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Inputs were pinned at `3ec973d625a1aced38545d4d46000651ed099323`.
This packet covers one function, from VA 0x36c5720 through 0x36c5a72.
It uses the compiler and reader utilities from the adjacent
[prefix packet](../README.md).

## Observations

The [disassembly](envelope.asm) and [record](records.json) use the
indexed FDE at 0x11efe28. The action envelope at 0x38d91b0 calls the
function at 0x38d9215. The nested writer at 0x3d37e80 calls it at 0x3d37ea3.
The selector subtracts 134 from the input word. Borrow selects arm 20.
The signed table at 0x79b570 has 92 entries.

| Arms | Function-relative entry | First encoder |
| --- | --- | --- |
| 14, Order | +0x22c | 0x37b97a0 via 0x64e8f90 |
| 52, MultiSig | +0x21d | 0x3d37e80 via 0x64e8f88 |
| 0–13 and 15–16 | +0x4d | compact |
| 17 | +0x2ee | compact |
| 18–91 except 52 | +0x42 | compact |

The two special calls receive the payload at action +8. A status other
than 418 propagates. With 418, the absent vector sentinel at +8 selects
the general encoder. A present vector bypasses it. Whether either helper
ever emits the absent case remains unresolved. The general path constructs
a one-byte zero prefix, configures the serializer with 0x400, calls
0x36b1600 and concatenates at 0x3d9e820. Encoding error maps to 193.
The shared result store begins at +0x1aa. The Rust inference is a
`Result<Option<Vec<u8>>, Status>` from the special calls.

## Independent rebuild

[The new Rust body](envelope.rs) uses the existing MIT
[enum](../../RE-005-node115-action-serialize-dispatch/action_serialize.rs)
and [dispatch](../../RE-009-node115-abci-action-payload/payload.rs).
The build accepts Rust source only. The two special encoders
are external declarations. The serializer's payload shapes and the
112-byte status union are layout witnesses. They do not establish the
complete payload or error schema.

The [previous comparison](../../RE-009-node115-abci-action-payload/comparison.json)
remains a failed 814-byte build against 851 bytes. Its original compiler
body and three child target hashes are rechecked. A closure with an
inlined result pass-through moved the return to a common store but still
gave 847 bytes. The identity map on the encoded vector separates its
ownership transfer from the conversion of the error. This leaves the
data unchanged. The final build also reproduces the original 0x100-byte
frame and all five dispatch offsets. The precise original source syntax
remains unknown.

Two independent output directories produced the same [unlinked object](envelope.elf.hex).
The 851-byte function has 790 equal raw bytes and 787 of 787 equal fixed
bytes. Only 16 real four-byte ELF relocations are excluded, one PC32
table reference and 15 calls. All operands, symbol roles and destinations
are checked independently. All 92 additional table RELAs select exactly
the same function-relative destinations as the native signed words.
Their addends are recorded separately and never count as masked text.

The FDE's CIE and two PC32 links are validated before comparing every CFI
instruction. The CIE personality slot leads to 0x5cad7b0. The full
24-byte LSDA agrees. The serializer's range lands at +0x31b, concatenation
lands at +0x308 and the remaining range has no pad. Both resume calls
resolve through the PLT to `_Unwind_Resume`. There is no linked placement,
complete helper, runtime, module, or whole-ELF claim here.

## Reproduce

Run from the repository root with an offline Cargo cache, x86-64 Linux,
Rust 1.95.0, GNU objdump 2.42 and Python 3.12.3.

```sh
P=research/work-items/RE-005-i3912-envelope-neighbors/payload
(cd "$P" && sha256sum -c MANIFEST.sha256)
bash "$P/build.sh"
python3 -B "$P/native.py"
python3 -B -m unittest discover -s tests -p test_action_wire_envelope_payload_115.py -v
python3 -B "$P/propose.py"
objdump -Mintel -d --start-address=0x36c5720 --stop-address=0x36c5a73 artifacts/node/115/hl-node
```

The [offline run](offline.log) records the locked builds, raw difference
offsets, tests and isolated byte-progress totals. The tests reject a change
in each compiler table addend, each native destination, each relocation
field and addend, instruction constants, incoming and outgoing calls, frame
metadata and cleanup data. Output under `work/candidate-envelope.json` is
an unregistered candidate. Neither node nor rebuilt code is executed.
