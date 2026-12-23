# RE-006-i3912-book-pretty-json

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only;
the captured binary was never run. Issue #3912 (action-wire part list p03; the code belongs to orderbook, see below).

Status: **matches outside relocations** for 2 new windows, 0x38ccce0..0x38ccfcc and 0x38cd8c0..0x38cdbac (748 B each,
654 B raw-equal each, 27 relocation operands each checked by kind and destination). No gate change. Neither extent was
registered before (census.py checks the whole registry; offline.log).

## Observations (offline.log, census.json)
- Both bodies are instruction-identical apart from rip-relative and call displacements. Each has one direct caller:
  0x45f7d5f calls 0x38ccce0 and 0x461591f calls 0x38cd8c0.
- The body writes an 8-field struct through `<&mut serde_json::Serializer <&mut Vec <u8>, PrettyFormatter>>`: begin_object with the
  overflow-checked indent increment, then the keys halfs, oid_to_key, cloid_tracker, bod, asset, user_states (key inside the
  callee 0x3918370), last_trade_px, total_sz and SerializeStruct::end (0x3918430). halfs, oid_to_key, asset, last_trade_px and
  total_sz go through out-of-line serialize_field calls that take the key; cloid_tracker and bod are written inline
  (key via 0x4713ba0, then ": " and a fallible value writer).
- These are the field names and order of the registered rmp Book writers 0x38ccfd0, 0x38cd250, 0x38cd640 and 0x38cdbb0
  (RE-006-book-writers-23f7e60). The compiled stand-in reproduces the bytes outside the relocation fields, and every
  destination is checked by census.py (operands in census.json: 7 constants equal, 14 calls to FDE starts, 3 GOT function
  slots, 1 relocated datum, 2 other).
- dests.py lists the target destination of every field for both windows. 23 of 27 are the same; 4 differ: the halfs
  field writer (0x4654660 / 0x464be20, the two Levels groups of RE-006-book-json-23f91c0), bod (0x4217f90 / 0x4218880), asset
  (0x46459a0 / 0x464cc40) and user_states (0x3918370 / 0x39183f0).

## Method (read this before reusing the numbers)
One compiled body is used for both windows. The second window is a copy whose call destinations differ from the first; the
operands were checked against node #115 by kind and destination, not linked. This is the copy rule the owner accepted on
2026-12-17, stated here so it is not mistaken for two independent compilations.

## Build
`harness/` is the RE-006-node115-orderbook-fde-wave3 harness (rustc 1.95.0, opt-level 3, overflow checks, thin LTO, vendored
serde 1.0.229, rmp-serde 1.3.0, rmp 0.8.14) plus serde_json 1.0.154 (raw_value) and these codegen-context devices, none of which
is a claim about node source:
- `ser_json_pretty` (serde_json::to_vec_pretty) for BookDirect and for two company structs (Company, Company2) whose SideMap,
  u64, Px and Sz fields use other keys, so the generic serialize_field instances keep their key argument.
- SideMap serializes as a two-element sequence of an inline(never) LevelsP writer, with the SideMap impl inlined, so
  serialize_field for halfs is too large to inline into Book (as in node #115, where 0x4654660 inlines the side writer).
- CloidTracker, BookOrdersDirect and LevelsP return an error on a black_box test, so LLVM cannot fold their result to Ok;
  node #115 tests rax after both inline value calls.
The first build without these devices gave 757 B (halfs inlined, constant keys propagated); with them, 748 B.

## Inferences
- Owner orderbook: the type is the Book of the registered orderbook writers above. The two windows are presumably the perp
  and spot instances (two field types differ); which is which is not settled here.
- The stand-in types (SideMap, OidToKey, CloidTracker, BookOrdersDirect, UserKey/UserStateVal) are not the node types; only the
  Book field order, the key strings and the serializer type are supported by the bytes.

## Reproduce
`bash build.sh OUTDIR` then `python3 census.py --verify --rebuild OUTDIR/obj`; `python3 census.py --verify` checks the stored
bodies against node #115 without a build; `python3 dests.py` prints the destination table. Test: tests/test_i3912_book_pretty_json.py.
