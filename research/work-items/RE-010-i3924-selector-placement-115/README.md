# RE-010 #3924 · Withheld-body group selector placement

Node #115, Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The source is the 1,659-byte Rust object at offset zero in
[the earlier selector](../RE-010-i3924-ad23-liquidgroup-selectors/rebuilt.hex).
The earlier packet checked linked equality using observed destinations.
Here the predictor has no need to read 0x262bc00..0x262c27b. It ignores
the earlier selector's targets, linked bytes and operand bindings. It
reuses only the stored source, compiler metadata and iterator object.
No new Rust build or gate change is claimed.

## How the eleven destinations are selected

The [other ordered group selector](../RE-010-node115-net-child-vault-groups/)
at 0x25e3c50 likewise maps a set of u32 inputs into a BTreeSet of u64.
Its eight fields supply seven destinations for ten uses in the withheld
selector. They cover classifier, vacant insertion, map drop, the B-tree
panic location, unwrap failure, unwind resume and cleanup panic. The
classifier wrappers and anonymous location have explicit role mappings.
Legacy symbol hash suffixes differ. Repeated peer references must agree.

The outstanding call is to the tree iterator. Its compiled 538-byte
body agrees outside four relocations with three complete FDEs, at
0x23876e0, 0x37c3960 and 0x5133d90. The selector's one PC32 symbol also
occurs in this iterator. Requiring the very same panic location address
as in the peer selects only 0x23876e0. Changing that input to the
second copy's location selects the second copy instead and breaks the
placement. Distance to the selector plays no role.

The linker writes S + A − P into zero compiler placeholders. S is the
slot for GOT uses. The 1,615 bytes outside the eleven fields remain
unchanged. Raw equality rises from 1,617 to 1,659 bytes. This uses
target-assisted evidence from the same node, with role choices informed
by prior analyses. It does not independently reproduce the link or show
that every helper matches. In particular the old map drop body still
differs outside its relocations.

## Replay

From the repository root with the pinned node available as data:

```sh
python3 -B research/work-items/RE-010-i3924-selector-placement-115/verify.py
python3 -B tools/run_tests.py tests --only tests/test_selector_placement_115.py
```

The tests include a reader refusing all access to the selector during
prediction, alternative iterator locations, changed classifier slots and
an altered non-relocation byte. Neither the node nor a reconstructed
application is run.
