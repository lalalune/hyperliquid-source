# RE-004 #3913: the second text reader of a FeeTracker

Fees, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF VAs, end exclusive.

`0x1ed4320..0x1ed86ed` (17,357 B) is serde_json's `deserialize_struct` over `StrRead` with the derived `FeeTracker`
visitor. It is a second instance next to 0x40ebcb0 in RE-004-fees-tracker-readers, probably from another crate. The rebuilt body is equal outside
its 250 relocation fields: 16,427 bytes before placement and all 17,357 after it. The unwind program and call sites
are equal, no other function has this shape and both one-byte shifts fail.

## What it needed

The types are those of RE-004-fees-tracker-readers, unchanged. The difference is in who else uses them:

- Only one place reads a FeeTracker from JSON. The drop of `Option<SeqMap<User, FeeUserState>>` then has
  one caller and is inlined. The control also reads it from bytes and as an `Option`, and no body has the target's length.
- `BTreeMap<User, L1Map<Token, Wei>>` and `BTreeMap<Token, Wei>` are iterated by value elsewhere in the harness.
- The harness is built with 4 codegen units. With 16 the body has 18,320 bytes.

A scratch build that reads bytes instead has the same length but 15 other bytes, so the input is text.

## Commands

```
bash research/work-items/RE-004-fees-tracker-json-reader/build.sh
python3 -B research/work-items/RE-004-fees-tracker-json-reader/census.py
```

`build.sh` copies the harness of RE-002-node115-serde-family-b, applies `bytes.patch` of RE-004-fees-tracker-readers
and `json.patch` of this packet, and builds it twice plus the control: rustc 1.95.0, ThinLTO, 4 codegen units,
overflow checks, serde_json 1.0.152. The two builds are identical. `census.py` uses the comparator of
RE-004-fees-tracker-readers and `offline.log` is its output. Nothing here runs the node.

## Limits

- Every data field of the body is equal. One text reached only through a callee differs (0x43e1d1).
- Callees are bound by symbol and get no credit. These 14 direct ones have another body here:
  0x1d75420, 0x1daed20, 0x1eab220, 0x23136f0, 0x24432e0, 0x2447f90, 0x247a9b0,
  0x24f9690, 0x25010a0, 0x25e0210, 0x25e0f30, 0x2d5e190, 0x2d65730, 0x2d6a460.
