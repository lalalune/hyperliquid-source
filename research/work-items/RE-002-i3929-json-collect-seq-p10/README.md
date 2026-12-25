# RE-002 · serde_json sequence writers over map pairs

Issue #3929, dependency `vendored-crates`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The node was only read, never executed.

## Result

One generic Rust harness, [harness/src/main.rs](harness/src/main.rs), compiled with the published serde_json
1.0.154, serde 1.0.229 and itoa 1.0.11, gives 91 bodies that equal 262 whole `.text` functions
(486,034 bytes) outside their relocation fields. Relocation fields stay zero in [bodies.bin](bodies.bin), so no
window is raw-equal; 461,538 bytes are equal as they stand.

All 262 are `Serializer::collect_seq` of `&mut serde_json::Serializer<&mut Vec<u8>, F>`, with F the pretty or
the compact formatter. The first 158 were registered on 2026-12-17, the next 96 with three more sets of types, and 0x2572700 on 2026-12-23
(issue #11389): a compact L1Map writer whose 24-byte value is written by an out-of-line collect_seq of its own
(0x2534420), as for a Vec value. The stand-in value Vec of (H160, u32) pairs (and of (u32, H160) pairs, which compiles
to the same caller) gives that code; the element type of the node is not known.
0x25760e0 (pretty) and 0x2559c60 (compact), also 2026-12-23, are L1Map writers of String keys and u32 values whose
word is loaded late, as for the u64 newtypes of the ext crate: the u32 newtypes U1 (hand-forwarded) and U2 (derived)
both give that code. 0x2531d90 (compact, 2026-12-23) is an L1Map writer of String keys and String values that
are loaded the same way: the String newtypes S1 (hand-forwarded) and S2 (derived) of the ext crate both give that code,
and the plain String value instance of the same harness does not.
0x462c640 (pretty) and 0x502b5f0 (compact), also 2026-12-23, are L1Map writers of H160 keys whose 24-byte value is
written by an out-of-line collect_seq over a B-tree (the node callees 0x45f8db0 and 0x5022e60). A BTreeSet of u32 values
gives the caller code once `to_vec` of a bare set is a second user, so the set writer stays out of line and is called
with the serializer first. The callee code differs from the compiled set writer, so only the callers are matched and the
element type is not established. The value writer returns no error that the callers test, which the infallible u32
writer also gives. 0x5007fd0 (pretty) has 41-byte pairs: an H160 key and a 21-byte, byte-aligned value written out of
line by 0x5363ff0. 0x2531640 (pretty) calls the set writer 0x25bc6c0 with the set first, as a set with no other
user gives: a BTreeSet of u64 values gives the caller code, and here too only the caller is matched. The stand-in `Bn<21>` gives that layout.
More functions that this harness matches are held by packets that registered them first and are left out here:
0x2560330, 0x4605470 and 0x505e3d0 (harness-rematch-02), 54 in dep-json-l1map-pair-seq,
25 in the i3929-psj windows and 21 in other packets.

## Observations

- Most take a nine-word iterator. Word 0 equal to 2 selects two slices of pairs (a ring buffer); other
  values select a B-tree iterator whose length is in word 8. Each item is written as a two-element array.
- Some take a reference to a vector of pairs and write the first half from behind the second. A map type whose
  own iterator struct wraps `slice::Iter` gives their code. In one
  (0x2574b30) each row has a leading word that is not written. The harness forms with `&Vec<(K, V)>`, `&[T]` and
  `iter().map(..)` that were tried do not.
- The pair stride and the offset of the second half are read from the code. Stand-in types give that layout.
- 4,382 operands lead to a named library function that the harness also compiles (RawVec growth, itoa, string
  escaping, SerializeTuple). For 4,374 the callee has the compiled code outside relocations too.
- 4 of the other 8 are `SerializeTuple::serialize_element::<&f64>` in 0x2579490, 0x257c2a0, 0x46057c0 and 0x5060ef0.
  The callee there differs, so the second half of those pairs is not an f64. Only the caller is matched.
- The other 4 are the B-tree set writers called by 0x462c640, 0x502b5f0 and 0x2531640 (see Result).
- The node holds several copies of the itoa u64 writer, for example 0x243c060 and 0x2e06970. Some functions
  call two of them. One symbol may therefore have several destinations, where each holds the code of that symbol.
- The itoa writer must have the compiled code, because the code of the caller does not tell i64 halves
  (366-byte writer) from u64 halves (322 bytes). For 0x256b3c0 and 0x503e720 an i64 value gives equal caller
  code, but the node calls the u64 writer, so the value is u64.
- All 471 panic locations name the file, line and column that the compiled code names in serde_json
  `src/ser.rs`. The target path is `z_vendor/serde_json`.
- Every GOT slot leads to the symbol or to one fixed function per compiled symbol.

## Inferences and limits

- The iterator is written as the `L1Map` of this repository (ring while small, B-tree when large), the other
  container as `VecMap`. Those types and their names are inferred. The compiled bytes fix only layout and
  control flow.
- The element types are layout stand-ins: `H160` is 20 bytes passed to a hex writer, `W<N>`, `H<N>`, `P<N>` and the byte-aligned `Bn<N>`
  are payloads with an out-of-line writer, `PhantomData` stands for a key that is written as null, `Date`
  and `Day` are 12 and 4 bytes written through a Debug form, `Q` and `Fw` are written through their first
  field only, and `G` is `W` with a tag that makes each use a type of its own. 680 operands lead to stand-ins or to the out-of-line tree step.
  Their addresses and sizes are recorded, not their identity. Windows name no type.
- Integer newtypes from [harness/ext](harness/ext/src/lib.rs) load their word later than those of the main crate.
  Hand-written and derived `Serialize` differ in instruction order. This suggests, but does not prove, which form
  the types of the node have.
- `equal_candidates` counts how many harness instances compile to the same code for a target.
- The tree step is kept out of line by an attribute, because the node shares it between many callers.

## Controls and reproduction

[rebuild.py](rebuild.py) refuses flipped bits, starts shifted by one byte and omitted relocations, two destinations
for one symbol unless they hold equal code, and one destination for two symbols. The counts and the result of a second clean build are in [offline.log](offline.log).

```sh
p=research/work-items/RE-002-i3929-json-collect-seq-p10
python3 -B $p/rebuild.py                      # replay
python3 -B $p/rebuild.py --build NEW_DIR      # compile, search and compare with the record
python3 tools/run_tests.py --only tests/test_json_collect_seq_p10_115.py
```

Next: the shapes of this family with nested containers, serde content serializers and other writers.
