# RE-002 #11389: rmp-serde writer of SetGlobalOracleKindMap (2 functions)

Node #115 functions 0x2274810 and its copy 0x419a340 (627 B each) match one compiled body outside relocations
(1,198 of 1,254 bytes raw-equal; the rest are relocation fields):

```rust
// rmp-serde 1.3.0, Serializer over rmp_serde::to_vec's FallibleWriter
<&mut rmp_serde::encode::Serializer<&mut FallibleWriter> as Serializer>::serialize_newtype_struct::<(Option<A>, Option<B>)>
// for #[derive(Serialize)] struct SetGlobalOracleKindMap(pub (Option<A>, Option<B>)), A and B String newtypes
```

Neither extent was registered before (checked against origin/main before registration).

## Observations (from the target)
- The newtype name is passed in by the caller: `lea rdx` to 0x5f178d, which holds `SetGlobalOracleKindMap` (22 bytes). The
  callee compares it with `_ExtStruct` (length 10) and otherwise writes the tuple.
- Callers: 0x2274810 from 0x2274b8b, 0x2274bd1 and 0x2274ce5 in 0x2274a90 (registered, node115-alt-action-serialize-2274a90,
  the newtype writer of the Vec of these items, 0x30-byte elements); 0x419a340 from 0x41a08db, 0x41a0921 and 0x41a0a35
  in 0x41a07e0 (registered copy). The owner table (RE-001-node115-function-owners) gives lead `crate:rmp_serde` for both.
- Callees: `write_array_len` 0x25e7940 (len 2), `write_str` 0x25e8750 for each Some element (None is an inline 0xc0 push),
  `Tuple::end` 0x22997f0 with an empty buffer, and Vec growth through `finish_grow` 0x231dc90 and `do_reserve_and_handle`
  0x231e050. A failed `try_reserve` returns io::ErrorKind::OutOfMemory (0x2600000003): this is rmp-serde's FallibleWriter,
  so the serializer is `rmp_serde::to_vec` / `to_vec_named`, not `encode::write` into a `&mut Vec<u8>` (an unlogged probe
  with `encode::write` gave a 436-B body with `do_reserve_and_handle` called directly).
- `cmp byte [r14+0xc], 2` (bytes mode ForceAll) is computed and then not used. In ForceAll mode the first element's
  OnlyBytes probe fails, so both branches write the array header and end with no buffer; LLVM merged them.

## Inferences
- Both tuple elements are serialized inline (an inline nil push plus a `write_str` call). In this harness that happens
  only when the two elements have different types. With two `Option<DecimalString>` elements, `Tuple::serialize_element`
  has two call sites, stays out of line and keeps the byte-buffer branch: 359 B (control.py same-elements, offline.log).
  So the second element is probably typed differently from the first in the node (for example two distinct decimal-string
  newtypes), but the real element type names are not established. `OtherPx` in the harness is a stand-in name.
  RE-010-alt-action-serializers models the tuple as `(Option<DecimalString>, Option<DecimalString>)`; that packet did not
  reach these two functions.

## Method
[harness](harness) (MIT, no unsafe) is the RE-002-i11389-rmp-user-unit-tuple-p08 harness setup (rustc 1.95.0, ThinLTO,
jemalloc, vendored serde 1.0.229, rmp-serde 1.3.0, rmp 0.8.15) with stand-in types. Types E0..E7 give rmp's string, array
and tuple helpers more users, and `grow64` adds RawVec users with other element sizes. Whether each of them is needed was
not tested. The packet builds with codegen-units 4 (set through CARGO_PROFILE_RELEASE_CODEGEN_UNITS). Control: the same
harness at codegen-units 16 gives 771 B (offline.log). Unlogged probes at 1, 64 and 256 units inlined the function away
or gave other sizes. They are not claimed.

[rebuild.py](rebuild.py) (adapted from RE-002-i11389-rmp-user-unit-tuple-p08) builds the harness, compares every compiled
`serialize_newtype_struct::<(Option<..>, Option<..>)>` for the FallibleWriter serializer with the unregistered target
functions of the same length, binds every relocation field (callee extents, and code equality where the callee was
compiled too), and replays the stored record with flipped-byte, shifted-start and omitted-relocation controls. Of the
16 callee operands, 8 point to helpers whose code equals ours (finish_grow, do_reserve_and_handle) and 8 to helpers whose
code differs (`write_array_len`, `write_str`, `Tuple::end`: other inlining in the full node); those are bound by symbol
and extent only.

`python3 rebuild.py` replays; `python3 rebuild.py --build DIR` rebuilds and must equal the stored record;
`--write` registers the windows in research/byte-windows/dep-set-global-oracle-map-p08.json. `control.py DIR VARIANT`
runs the controls. [offline.log](offline.log) holds the commands and outputs.

## Unknowns
- The real types of both elements (decimal string newtypes, possibly validated wrappers) and how SetGlobalOracleKindMap
  sits in the node's set-global action.
- Why the node's E-type helpers stay out of line; this harness gets that with stand-in users.
