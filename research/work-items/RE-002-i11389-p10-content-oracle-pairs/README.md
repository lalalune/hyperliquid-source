RE-002 #11389 · ContentSerializer pair writer over buffered PerpCoin / config-change rows (vendored-crates p10)
===========================================================================================================

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static evidence only, no gate change.

Result
------

Three node functions of 1,593 bytes each, 0x257fb20..0x2580159, 0x46225d0..0x4622c09 and 0x4ffd740..0x4ffdd79
(shape 48b172c3bf on the vendored-crates p10 part list), are relocation-qualified matches of one rustc 1.95.0
ThinLTO body:

    <serde::private::ser::content::ContentSerializer<serde_json::Error> as Serializer>::collect_seq
        ::<Iter<Unvalidated<PerpCoin>, UnvalidatedReferenceOracleConfigChange>>

serde 1.0.229 and serde_core 1.0.229 own the compiled method. The windows are tagged `action-wire` /
`vendored-crates` like the sibling windows of RE-001-node115-content-action-fields (0x45f4180, 0x4617840), and are
not first-party credit. offline.log holds the command output behind every number here: 3 functions, 4,779 bytes,
4,382 raw-equal bytes, 30 compared callees with equal code and 0 with other code.

What the code shows
-------------------

- Iterator: the hybrid L1Map iterator (tag 2 = two ring slices, else a B-tree iterator), ring stride 0x48 with
  the value at +0x18; the tree arm calls 0x2390880 (`btree::map::Iter::next`).
- Key: 0x2507200 (ContentSerializer::serialize_newtype_struct, compared: equal code) with `PerpCoin` (0x459578,
  8 bytes), then wrapped in Content::NewtypeStruct `Unvalidated` (0x5f174d, 11 bytes) inline.
- Value: 48 bytes written by 0x28e0f70 (registered elsewhere as Serialize for UnvalidatedReferenceOracleConfigChange).
- Error type: the serde_json one; the same source with rmp_serde's error type compiles to a different body
  (not part of this record).

Method and limits
-----------------

- harness/ is the harness of RE-001-node115-content-action-fields (same Cargo.toml with repo-relative paths, same
  lock file, same sources) plus one line in src/prices.rs that instantiates the writer above. rebuild.py copies it
  and serde 1.0.229 into a new directory, makes serde's private `content` module public (digest-checked) and builds
  with `cargo +1.95.0`, `-C save-temps`, v0 symbols.
- Stand-ins, recorded and not compared: the harness's derived `UnvalidatedReferenceOracleConfigChange::serialize`
  (target 0x28e0f70) and the outlined `next_tree` (target 0x2390880; in the harness it is a 5-byte tail call to the
  B-tree step, as in the sibling packet). The field layout of the config-change type is the sibling packet's model;
  this packet does not identify the source crate or field names of the caller.
- Literal operands: the harness object holds `PerpCoin` next to another literal in one section, so the two named
  literals are compared at their own length (LITERALS in rebuild.py); other constants are compared in full.
- Relocation fields are bound to target destinations decoded from #115 and checked by role (GOT slot, callee
  extent and code, literal bytes). This is not a linked reproduction.

Reproduce
---------

    python3 research/work-items/RE-002-i11389-p10-content-oracle-pairs/rebuild.py              # offline replay
    python3 research/work-items/RE-002-i11389-p10-content-oracle-pairs/rebuild.py --build NEW  # rebuild, must equal record
    python3 tools/run_tests.py --only tests/test_content_oracle_pairs_p10_115.py
