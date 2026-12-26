# RE-010 #3912: the three writers of the `TT` scalar map, 0x2541380, 0x461d2a0 and 0x5028680

- Component: action-wire. Issue: #3912.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Question.** Three 1,443-byte functions had no registered window. They write a map into serde's buffered `Content` and hold the
strings `ReferenceOracleScalar`, `usdtUsdcPx` and `nativePx`. Which source gives them?

**Result.** One compiled body equals all three outside its relocation fields.

| Node function | End | Bytes | Raw equal | Fields | Value serializer it calls |
|---|---|---:|---:|---:|---|
| 0x2541380 | 0x2541923 | 1,443 | 1,320 | 32 | 0x28e1150 |
| 0x461d2a0 | 0x461d843 | 1,443 | 1,320 | 32 | 0x46b3250 |
| 0x5028680 | 0x5028c23 | 1,443 | 1,325 | 32 | 0x53aa0e0 |

The body is serde's default `Serializer::collect_seq`, instantiated for the buffered `Content` serializer over
`L1Map<ReferenceOracleScalar, UnvalidatedReferenceOracleConfigChange>`: the field `s` of `VoteGlobalAction::TT`. It is accepted by the
rules of RE-010-alt-action-serializers (`rebuild.py`: `search`, `measure`) on the basis `literals`. Three windows, 4,329 bytes, are registered.

## Observations

- The key of a row is one byte at `+0`; the value starts at `+8`; a row is 0x38 bytes. Byte 0 selects `usdtUsdcPx` (10 bytes at 0x5f68df),
  byte 1 `nativePx` (8 bytes at 0x4596a0). The key is stored as a unit variant with the enum name `ReferenceOracleScalar`
  (21 bytes at 0x5f6df4).
- On the path where the ring is exhausted the node computes the value pointer from a null row (`xor r12d,r12d; lea rbp,[r12+0x8]`)
  before it tests the row. The same three instructions occur in the registered writers 0x2200060 and 0x4153a80 of
  RE-002-node115-state-sequence-writers.
- In each copy the call for the value goes to the function registered as `Serialize for UnvalidatedReferenceOracleConfigChange`
  of that copy (table above). The tree branch calls `btree_map::Iter::next` (0x23918f0, 0x37c96c0, 0x513adc0).

## What gives the match

`verify.py --build` builds the harness of RE-010-alt-action-serializers (rustc 1.95.0, release, ThinLTO, 15 codegen units) against a
copy of `src/node115-alt-trading-action-serialize` with two edits. Nothing under `src/` is changed.

1. `scalar.rs`: the key of `TT.s` is the enum `ReferenceOracleScalar { UsdtUsdcPx, NativePx }` (camelCase) instead of `Index`.
   RE-002-i3929-rmp-l1map-action-seq already showed that the key is this two-variant enum, under the stand-in name `ScalarKind`.
   Here the name is an operand of the body, so the node's own name is needed.
2. `map_iter.rs`: the iterator of `L1Map` is a named type whose ring branch is `rows.next().map(|(k, v)| (k, v))`, the form of
   RE-002-node115-state-sequence-writers. This form computes the value pointer before the test of the row.

| Build (15 units) | 0x2541380 | 0x461d2a0 | 0x5028680 |
|---|---|---|---|
| both edits | accepted | accepted | accepted |
| key edit alone (the model's own iterator) | not accepted | not accepted | not accepted |

With the key edit and the `match rows.next() { Some(..) => Some(..), None => None }` form of RE-002-i3929-rmp-l1map-action-seq, the
body has the right length and lacks the one `lea` (130 differing bytes, all from the shift); that was a scratch build and is not replayed.

## Checks

- Replay (`verify.py`): equal length, equal bytes outside the 32 relocation fields, all literal operands equal to the node's bytes,
  identification by literals. 9 operands are literals; 87 are symbols.
- Called symbols (`callees` in `records.json`, written by `--build`): each of the 11 symbols of a copy has one node address. For the
  value serializer the identity is shown: the same build's function of that symbol equals 0x28e1150 and 0x53aa0e0, and 0x46b3250 is
  the record of that symbol in RE-010-alt-action-serializers. The other ten (`btree_map::Iter::next`, two `Content` drops, the
  sequence drop, `grow_one`, `handle_error`, `panic_in_cleanup`, jemalloc, `_Unwind_Resume`) are bound by address only: RE-010's
  build does not keep their bodies. The replay rereads the addresses; it does not show identity again.
- The catalogue marks 0x28e1150 "calls another function than this source at some call sites"
  (RE-010-i3912-serializer-callee-identity). That concerns the callees of 0x28e1150, not this call of it.
- `verify.py --controls`: 9 of 9 corrupted inputs rejected (a flipped byte with and without a repaired digest, another literal, the
  literals removed, a missing field, a short body, another callee, the callees of two copies exchanged, another target digest).
- `tools/catalogue.py` accepts the three windows as relocation-qualified.

## Why the model crate is not edited

Measured against the same 14-layout rebuild of RE-010-alt-action-serializers on main e558ef9e57 (4,194 functions accepted):

| Edits made in `src/` | Accepted | Lost against main | Gained against main |
|---|---:|---:|---:|
| both | 4,279 | 113 functions, 86,964 bytes | 198 functions, 243,776 bytes |
| key only | 4,192 | 2 functions, 874 bytes (0x46770d0, 0x4677d30) | 0 |

Of the 113 lost, 66 are stored records of that packet (main itself no longer gives 3 others of its 4,127). Other packets also bind the digests of
the model's files. So both edits stay in this packet. Those rebuilds were scratch runs; their logs are not part of the packet.

## Limits

- Ten of the eleven called symbols of each copy are bound by address only (see Checks).
- The codegen unit count and the fixed build path are devices of RE-010's build, not claims about the node's crates.
- Whether the node's `L1Map` iterator has the `next().map(..)` form everywhere is not shown: the model's own form gives 68 other
  functions that this form does not (113 against main, table above).

## Reproduce

```
python3 research/work-items/RE-010-i3912-tt-scalar-map-writers-115/verify.py --controls
python3 research/work-items/RE-010-i3912-tt-scalar-map-writers-115/verify.py --build work/tt-scalar --controls
python3 -m unittest tests.test_i3912_tt_scalar_map_writers_115
```

The second command compiles twice (about five minutes) and needs `/tmp/node115-re010-action-serializers` to be absent. `offline.log` is its
output on main e558ef9e57 without the compiler's own lines.

## Next step

Find which of the 68 functions need the model's own iterator form and why, so that one iterator source serves both groups.
