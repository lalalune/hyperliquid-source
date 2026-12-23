# RE-001 (issue 3906) · node 115 0x3cf6c50: drop of Result<SmallMap<Void, ()>, serde_json::Error>

Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Offline only: the captured binary is read, never executed.

## Observed (offline.log)
- The .eh_frame FDE 0x3cf6c50..0x3cf6d56 (262 B) had no registered window. It is called from landing pads of the
  map-void JSON reader 0x3cb0dd0 (registered by RE-001-map-void-3c98000).
- Word 0 selects the arm: 0x8000000000000001 is Err (Box of the 0x28-byte serde_json ErrorImpl, io::Error code
  dropped by 0x3d09c10), 0x8000000000000000 (tested with neg/jno) is the B-tree arm, freed by an inlined dying_next
  loop (0x3909ff0); any other value is the VecDeque arm, whose elements are uninhabited, so nothing is freed.
- build.sh compiles the RE-002-node115-elf-json-small-map model with the map-void value.rs (uninhabited key Void),
  8 codegen units, rustc 1.95.0, plus models.rs of this packet. Its
  drop_in_place::<Result<SmallMap<Void, ()>, serde_json::Error>> equals the node bytes in 239 of 262 bytes and in
  every byte outside the 6 relocation fields: _rjem_sdallocx through its GOT slot (3), _Unwind_Resume, and two
  registered callees (dying_next 0x3909ff0, node115-w20-sysroot-mono-3909ff0; io::Error drop 0x3d09c10,
  node115-w20-unattributed-b-3d09c10), whose probe copies are different bodies (834 vs 850 and 206 vs 160 B).
- Negative (offline.log): the map-void build unchanged gives this drop as 151 B (0x97) with BTreeMap::drop out of line.
  Two never-inlined consumers BTreeMap::into_iter().collect() (models.rs) make rustc inline it: 262 B.
- build.sh renames the model allocator imports malloc/sdallocx to _rjem_malloc/_rjem_sdallocx, the names the node
  imports; only symbol names change.

## Inferred
- The node type is the base 64-entry pair map (VecDeque arm, B-tree arm) read from JSON with a key type that
  cannot be constructed from a map key, as RE-001-map-void-3c98000 describes, and a unit value.

## Unknowns
- The real key and value types and why the B-tree drop is inlined in the node (here forced by two extra consumers,
  a build device). The component is foundation (the map reader packet and the neighbouring map drops).

## Replay

    bash research/work-items/RE-001-node115-p06-mapvoid-drop/build.sh OUT
    python3 -B research/work-items/RE-001-node115-p06-mapvoid-drop/tools/packet.py research/work-items/RE-001-node115-p06-mapvoid-drop --rebuild --objects OUT/objects
    python3 -B research/work-items/RE-001-node115-p06-mapvoid-drop/tools/packet.py research/work-items/RE-001-node115-p06-mapvoid-drop --check
