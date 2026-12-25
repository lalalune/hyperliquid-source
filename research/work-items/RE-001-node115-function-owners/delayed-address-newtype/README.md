# RE-001 #11362 · Delayed user Address writers

Action-wire callers, foundation dependency windows. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e8b94e1fe98af09250912967eec52ea37a9a4819. Scope confined to this folder.

## Evidence

Both registered generic rmp-serde 1.3.0 serialize_newtype_struct labels
leave the caller open. Following the sibling delayed-action-tuple collector
gives these specific user field paths. Original ELF VAs, actual half-open
.eh_frame bounds, .text file offset VA minus 4096.

| Row call | Adapter FDE | write_str | Inline peer formatter call | Peer write_str |
|---|---|---|---|---|
| 0x27559b6 | 0x2277b70..0x2277c4b | 0x25e8750 | 0x4d75ca6 | 0x57cf860 |
| 0x2755cf4 | 0x226e3e0..0x226e4bb | 0x25e8bf0 | 0x4d758e3 | 0x57cf5d0 |

Both pass record+272 in R8 and Address at 0x5ed201 with length seven.
The length check alone skips the ten-byte _ExtStruct case. In that
other case formatting still occurs but the result reports expected tuple
(14 bytes at 0x5f3c3c). On the normal path R8 becomes RDX, and the
formatter takes a 42-byte buffer, 20 input bytes and zero skip flag.
The returned pointer in RAX moves to RSI with length in RDX. Both
RE-010-i3924-delayed-action-rmp-serialize inline peers supply the same
record offset directly in RDX. All six indirect calls across those
four functions use slot 0x64e4d08, RELATIVE addend 0x2eabb50,
registered impl-serde 0.4.0 to_hex_raw. This supports the same fixed
width hex encoding. The adapters retain dependency ownership.

## Comparison and limits

Reuse the archived RE-010-alt-action-serializers Rust object extracts,
one shared source body at offset 12536. No new build. Both raw 204/219,
both placed 219/219. Apply S-4-P only at +98/+187 GOTPCREL, +109 PLT32,
+201 PC32. No masks. Reject every single byte low-bit flip, each binding
shifted by one, and swapping in the peer writer. Controller can refine
both existing windows with these calls and placements. No new coverage,
exclusive caller claim, gate or transitive source identity. The source
formatter symbol names the reconstructed hex module. Binding its slot
does not prove the module matches the entire impl-serde helper.
Next resolve the differing broadcaster key and tail at 0x282f570.

## Reproduce

Static only, repository root, Python 3.12.3, Capstone 5.0.7 and pyelftools.
offline.log retains source hashes, raw bytes, decoded slices and controls.

    p=research/work-items/RE-001-node115-function-owners/delayed-address-newtype
    python3 -B "$p/replay.py" >work/address.log && cmp work/address.log "$p/offline.log"

Base make verify failed on the unrelated tools/gas_auction_price.py
pin and make catalogue-check on stale research/catalogue/components.json.
