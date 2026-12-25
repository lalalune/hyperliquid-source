# RE-002 #11389: rmp-serde writer of the 2-tuple (newtype over a 20-byte hash, ()) (3 functions)

Node #115 functions 0x22919d0, 0x41c4670 and 0x5312cf0 (448 B each, shape dbfa0f2999) match one compiled body outside
relocations (1,255 of 1,344 bytes raw-equal; the rest are relocation fields):

```rust
// serde_core 1.0.229 tuple impl, monomorphised for rmp-serde 1.3.0 over Vec<u8>
<&(User, ()) as Serialize>::serialize::<&mut rmp_serde::encode::Serializer<Vec<u8>>>
// User = #[derive(Serialize)] newtype over a 20-byte hash written by impl-serde 0.4.0 (stand-in name)
```

None of the three extents was registered before (checked against origin/main before registration).

## Observations (from the target)
- `cmp byte [rdx+0x1c], 2` selects the bytes-mode branch of rmp-serde 1.3.0 `serialize_tuple` (Tuple with an empty
  byte buffer, then `write_array_len(wr, 2)` at 0x25e7c10); the other branch writes fixarray 0x92 directly.
- The bytes-mode branch has no `to_hex_raw` call: the element's `serialize(OnlyBytes)` attempt is folded to an error.
- One call through GOT slot 0x64e4d08 (R_X86_64_RELATIVE to 0x2eabb50, registered as impl-serde 0.4.0 `to_hex_raw`) with
  buffer length 0x2a and byte length 0x14, then `rmp::encode::str::write_str` 0x25e8bf0.
- Second element: `Tuple::serialize_element` 0x2294250 (345 B, 9 call sites in #115), whose code equals our
  `serialize_element::<()>`; then `Tuple::end` 0x22999e0 (207 call sites).
- Callers: 0x22919d0 from 0x22055b0 and from rmp `collect_seq` 0x2258bb0, both looping with btree `Iter::next` 0x2387b20.
  0x41c4670 and 0x5312cf0 have 2 callers each. Owner table (RE-001-node115-function-owners): lead `crate:rmp_serde`.

## Inferences
- The first element is a derived newtype struct. rmp-serde's `OnlyBytes::serialize_newtype_struct` returns `Err` without
  touching the value, which removes `to_hex_raw` from the bytes-mode branch. Control: a bare H160 element compiles to
  493 B with a second `to_hex_raw` call (control.py, offline.log).
- The second element is `()` (its element writer has equal code to ours). A unit struct might compile the same; not tested.
- The element set is a `BTreeSet<(User, ())>` or another btree collection whose items are such tuples. The real type
  names and the owning first-party type are not established.

## Method
[harness](harness) (MIT, no unsafe) is the RE-010-i3924-delayed-action-rmp-serialize harness setup (rustc 1.95.0, ThinLTO,
jemalloc, vendored serde 1.0.229, rmp-serde 1.3.0, impl-serde 0.4.0) with stand-in types. Types E0..E7 only give
`Tuple::serialize_element::<()>` and `Tuple::end` more users, so both stay separate functions as in #115 (in an
unlogged probe without them both were inlined). The packet builds with codegen-units 16; other unit counts were tried in
unlogged probes only and are not claimed.

[rebuild.py](rebuild.py) (adapted from RE-002-i11389-sentry-ips-seq-element-p08) builds the harness, compares every
compiled body of the tuple writer with free #115 functions of equal length outside relocation fields, and binds every
operand: GOT slots, callee starts (`.eh_frame` extents), PLT targets. It replays bodies.bin and comparison.json with
controls (flipped bits, shifted starts, omitted relocations all refused).

    python3 research/work-items/RE-002-i11389-rmp-user-unit-tuple-p08/rebuild.py              # replay
    python3 research/work-items/RE-002-i11389-rmp-user-unit-tuple-p08/rebuild.py --build DIR  # fresh build, must equal the record
    python3 research/work-items/RE-002-i11389-rmp-user-unit-tuple-p08/control.py DIR          # negative control

## Unknowns
- 9 of 15 compared callees differ in code from ours (write_array_len, write_str, Tuple::end and others are other
  instances in #115); only this writer's own bytes are claimed.
- Which first-party structure holds the set (callers 0x22055b0 and 0x2258bb0 are not traced further).
