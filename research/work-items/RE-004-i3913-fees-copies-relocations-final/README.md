# RE-004 #3913: relocation fields of four fees windows whose callees are other compiled copies

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
Method and rules: `RE-001-node115-relocation-engine/README.md`.

## Question

Four windows reuse the compiled body of another window, and their rows say that some callees differ and that the concrete type is not
established. Is the type another one, or do they call other copies of the same functions?

## Result

Other copies. `callees.py` compares each differing pair in #115 ([offline.log](offline.log)).

| window | body of | differing callees |
| --- | --- | --- |
| `0x18a1370`, `0x1daed20` | `0x4875820`, drop of the fee tracker | drop of a user's state, of a vector and of a map of such states |
| `0x31375b0` | `0x1b6e480`, MessagePack pair of user and fee state | its readers of the user and of the state, drops of the state, of the pair and of the error |
| `0x465f420` | `0x50793a0`, pretty JSON entry of optional day rates | the serializer of the day rates |

- Drops of the state read the same two maps, at `+0x80` and `+0xa0`, with rows of 32 and 56 bytes. `0x18a1220` and `0x23136f0`
  (172 and 162 bytes) also call the same two tree drops.
- Vector, map and user-reader copies are equal instruction by instruction, apart from the addresses they reach.
- The error drops differ in one instruction: one copy passes the word of the `io::Error`, the other its address.
- The serializers have the same three one-byte keys and the same Location. The state readers `0x19bdf20` and `0x329f6a0` have
  different sizes; both are registered with bodies compiled for the same type and are not compared here.

A drop shows the layout of a type and not its name, so `0x18a1370` and `0x1daed20` are bound to that layout only.

| | |
| --- | ---: |
| windows, bytes | 4, 6,355 |
| raw-equal windows after | 4 |
| fields filled | 120 of 120 |
| predicted without reading the field, all confirmed | 33 |
| **only read from #115** | **87** |
| **of these, supported by nothing but the type of the field in the engine's record** | **82** |

The read fields hold the destination that #115 has, under the owner's decision of 2026-12-17; they are not rebuilt.
The older rows stay as `prior_candidate`. No owner, tag or gate changes.

```sh
P=research/work-items/RE-004-i3913-fees-copies-relocations-final
python3 -B $P/callees.py
python3 -B $P/rebuild.py --check --self-test
python3 -m unittest tests.test_fees_copies_relocations_115
```
