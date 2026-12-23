# RE-005: owned ValidatorL1Vote MessagePack writer at 0x50d0cc0

[#3912](https://github.com/lalalune/hyperliquid-source/issues/3912), component action-wire.
Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

| Function | Bytes | Raw equal | Outside relocations | Fields |
| --- | ---: | ---: | ---: | ---: |
| 0x50d0cc0 | 5,085 | 4,651 | 4,617 of 4,617 | 117 |

The [vote serializer packet](../RE-005-node115-vote-msgpack-serializers/) holds the source, the
build and the comparison of this body. Its `register.py` left the window out because another lane
had claimed the address. That claim has lapsed and now belongs to this packet, which adds the
window and no second copy of the evidence. The record and the bytes stay in that packet and are
pinned by digest.

## Observation

`tagged` serialization of `ValidatorL1VoteAction` into an owned `Vec<u8>` writer. The one direct
call is at 0x4d8879a in the registered dispatcher 0x4d86d80, the MessagePack writer of the owned
`Action`. That fixes the serializer and distinguishes this instance from the borrowed writers.

## Check

[register.py](register.py) replays the whole earlier packet, reads the stored body at its offset,
compares extent, CFI, LSDA, callees and constants through that replay, and requires exactly one
call at the site above. With a build directory it first extracts the new objects and requires them
to equal the stored models. [offline.log](offline.log) is the output with a fresh build and is
identical without one.

```sh
E=research/work-items/RE-005-node115-vote-msgpack-serializers
P=research/work-items/RE-005-i3912-vote-owned-50d0cc0
bash $E/build.sh work/vote-a
python3 -B $P/register.py work/vote-a | diff - $P/offline.log
python3 -B $P/register.py | diff - $P/offline.log
```

## Limits

Relocated operands are compared by the content they reach, not by whole-ELF placement. Item and
field names come from the earlier packet and carry its stated basis. No gate changes.
