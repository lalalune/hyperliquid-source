# RE-001 #3929 · Timestamped signed transaction pair at 0x530ffc0

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 8eca1a963a. Static only, linked ELF virtual addresses.
Can the 352-byte sequence entry be explained by the time serializer
and the known signed transaction conversion?

## Observations

The S3 ledger leaves attribution empty. FDE 0x13422b8 covers the
.text interval [0x530ffc0, 0x5310285). [check.py](check.py) decodes
the following edges from their enclosing FDE starts.

* The sequence at 0x52e0e50 calls this writer at 0x52e14bc, 0x52e16bb,
  0x52e175f and 0x52e179d. The advances at 0x52e16d0, 0x52e1774 and
  0x52e17c7 are 0x160 bytes. Another call is at 0x531d2f5 in 0x531d2b0.
* The writer emits 0x92 at 0x530fffc on the immediate pair path.
  The first item goes through 0x5321780 to 0x5307170, with the T separator
  at 0x53071e1. This is also the time element in the
  [address/time pair](../RE-001-node115-borrowed-pair-rmp/).
* The add at 0x531004b advances to +16. Both the byte-buffer test and
  the ordinary writer call 0x5acd160 then go through GOT 0x64e22c0
  at 0x53100aa and 0x5310166. Its RELATIVE addend is the
  [signed envelope conversion](../RE-011-node115-evm-signed-wire-176a1f0/)
  at 0x176a1f0. The first path drops the result then flushes the buffered
  prefix through 0x57cee80 and 0x57cfd20. The ordinary path calls 0x5b64380.
  Both paths and the unwind cleanup call 0x5b1ccc0.
* At 0x5b643c3 the nested writer takes +224 as the first field.
  The immediates at 0x5b643f5 and 0x5b64403 spell signature. The second
  key uses 11 bytes at 0x93eab6 (transaction), followed by the call at
  0x5b64443. This distinguishes the converted record from the input.

## Interpretation and comparison

The matched compiler symbol belongs to serde_core's Serialize for &T.
The registration uses foundation with dependency vendored-crates.
[pair.rs](pair.rs) adapts the MIT borrowed pair probe, with chrono time,
a 336-byte envelope model aligned to 16 bytes and a 304-byte wire model. The integer
arrays model storage only. Cloning, converting and destroying the value
are unresolved Rust ABI boundaries. The helper model describes the field
order and offsets. It does not establish the nested payload encoding.
No input or key is needed and neither binary is executed.

A single-field wire newtype gave 721 bytes at four codegen units.
Two named fields gave 698 at two units, omitting two reserve arguments.
At four units the full 709-byte body matches in two builds.
[records.json](records.json) retains hashes, unplaced differences and
operand bindings. 648 bytes agree raw and all 637 outside twelve PLT32
and six GOTPCREL fields agree. Each field is four bytes with addend -4.
The checker verifies direct destinations, three GOT targets, the unwind
import, 16 decoded relative-PC CFI rows and all 60 LSDA bytes at 0x3a2a30.
It rejects one bit flip per code and LSDA byte plus truncation, 770 controls.

[offline.log](offline.log) shows tuple end and reserve matching outside
their own operands. Six other direct helper extents differ. No helper,
caller, linked relocation, physical unwind, data, vtable or whole-ELF
identity credit. No vtable call observed in the compared function. No
gate change. Next investigate the transaction variant serializer reached
via 0x5b69bb0 with its own owner and scope.

## Replay

Linux AMD64, rustc 1.95.0 (59807616e), opt-level 3, checked overflow,
ThinLTO, four CGUs, import limit 100, locked offline RE-006 TWAP harness.
Python 3.12.3, Capstone 5.0.7, pyelftools 0.33 and GNU readelf 2.42.
The checker adapts the borrowed pair packet. Initial capture used --record
then --register and make catalogue. Replay ignores symbol disambiguators.

```sh
set -e
p=research/work-items/RE-001-node115-dated-signed-pair
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/dated-a work/dated-b; do
    python3 -B "$p/check.py" --check "$d" >"$d.log"
    diff -u "$p/offline.log" "$d.log"
done
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```
