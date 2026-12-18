# RE-008 #3928 · Signer-time map fields at 0x3d2cae0

Linux x86-64 hl-node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Staking dependencies, serde_json 1.0.154. Static ELF and compiler objects.
Reference df7f9ed7db. All intervals are ELF VAs with exclusive ends.

## Question and observations

The [CStaking pretty writer](../RE-008-staking-state-json-3c38550/) placed
the caller but produced a 102-byte body at the 122-byte signer-time map
boundary. Is this a different serializer or an iterator construction
that survives only in the error path?

The only direct E8/E9 candidates in .text to 0x3d2cae0 are calls at
0x3c3874a and 0x3c3876e in 0x3c38550..0x3c389ff. These pass jail_until
from +0x1a8 and signer_to_last_manual_unjail_time from +0x1c8.
Both compiler fields at +507 and +543 identify the same function.

* 0x3d2cae4 compares the compound tag with 1. The ordinary map path
  jumps from 0x3d2caed to 0x465af00. The other branch tests length 30,
  then compares two overlapping 16-byte slices with 0x4536b0 and
  0x455fd0. Together these spell `$serde_json::private::RawValue`.
* A mismatch passes error code 10 and zero line and column through
  slot 0x64e0b08. On token equality, 0x3d2cb22 compares zero to the
  first map word. Signed overflow skips the call to 0x4561da0.
  Otherwise 0x3d2cb2f constructs the ring iterator in RSP+8. Both
  cases jump at 0x3d2cb38 to 0x46f39b0.
* That helper requests 17 bytes via 0x64df480. It copies the first
  16 bytes at 0x7de6fb and stores the last byte 0x65 explicitly.
  It passes the owned string `expected RawValue` via 0x64e14f0, with
  allocation failure through 0x64df498. Another direct jump at
  0x46f751d reaches this shared error. No exclusivity or indirect
  caller claim.

**Inference.** These are the field dispatch and raw-value sequence
rejection inside serde_json. The map cannot be emitted by the raw string
serializer. Neither of the two observed keys is the raw-value token.
Only the normal entry path describes successful pretty serialization.
The time-map type, original inlining annotations and wrapper names are
reconstruction choices. No financial or runtime behavior is inferred.

## Compiled comparison

| Build | Extent | FDE | Raw equal | Fields | Placed | Masked hits / same size |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| Outlined | 0x3d2cae0..0x3d2cb5a | 0xe59f04 | 101 | 6 | 122 | 1 / 1636 |
| Outlined | 0x46f39b0..0x46f3a06 | 0xef8d88 | 70 | 4 | 86 | 1 / 572 |
| Outlined | 0x4561da0..0x4561e06 | 0xed2d00 | 102 | 0 | 102 | 1 / 452 |
| Inline | 0x465af00..0x465b058 | 0xeef108 | 321 | 6 | 344 | 53 / 266 |

Only the first two enter vendored-crates. The ring iterator and entry
already have dependency windows. No first-party or peer credit.
bodies.bin concatenates the two unmodified sections at offsets 0 and 122.
census.json keeps raw and placed streams, compiler fields, slot resolution,
constant bytes, CFI and all masked hits. PC32 and PLT32 use S+A-P,
addend -4. GOTPCREL uses the slot VA and the verifier checks the target
RELATIVE records. Full placement selects a single FDE in every row.
Each CIE and CFI program agrees after checking links. No LSDA or vtable
edge occurs in the four records. The entry panic Location has a different
source path. Its target line and column are checked separately.

Both variants retain the 1,199-byte root at all 50 original fields.
Outlining the iterator produces a 295-byte entry versus 344. Inlining it
leaves an 89-byte dispatcher versus 122. These negative bodies are
preserved. There is no single joint build match. Controls flip one bit
per byte, move each destination independently and reject truncated or
shifted bodies. The implementation of collect_seq, shared error internals,
the linked data layout and component identity remain open.

## Reproduce

Linux x86-64 with rustc 1.95.0, Python 3.12 and pyelftools 0.33.
build.sh replays the parent using its locked trading state dependency
graph. profile.py changes disposable source copies only. It extracts
the existing RawValueStrEmitter sequence error into a cold generic
function and inlines the custom error constructor. It exposes the
ring iterator as a function pointer to preserve the full return ABI.
The two builds differ only in the inline hint on the ring adapter.
Both use ThinLTO, 16 CGUs, overflow checks and saved pre-link objects.
No probe or captured executable runs. Use a fresh build directory.
Append --write to the final census command to regenerate body and JSON.

~~~sh
p=research/work-items/RE-008-staking-signer-times-3d2cae0
elf=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3d2cae0 --stop-address=0x3d2cb5a "$elf"
objdump -d -Mintel --start-address=0x46f39b0 --stop-address=0x46f3a06 "$elf"
bash "$p/build.sh" work/signer-times
python3 -B "$p/census.py" work/signer-times >work/signer-times.log
cmp "$p/offline.log" work/signer-times.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~
