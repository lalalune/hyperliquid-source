# L1Map::from_vec: 2 complete functions in node 115

- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Component: foundation (base/src/l1_map). Allocated from the uncompared list of consensus (#3926).
- Question: which source gives the map constructors at 0x4dbfbb0 (439 bytes) and 0x2db01c0 (444 bytes)?

## Result

probe.rs gives 2 functions that equal the 2 complete #115 FDEs (883 bytes) outside the 12 recorded
relocation fields; 835 compared bytes, each of them rejected when flipped. No body is raw-equal,
because the probe is not linked at the node addresses. offline.log has the exact counts.

## Observations

- Both functions take a Vec of (u64, value) pairs, sort it by key (insertion sort called directly,
  driftsort_main through a GOT slot), keep the last of equal keys (dedup_by with a swap), then store
  at most 64 pairs in a VecDeque after shrink_to_fit, or collect a BTreeMap above that.
- 0x4dbfbb0 is called from 0x50f9f80 and 0x50faf90. RE-001-node115-checked-bool-collect describes the
  collector before it: 16-byte rows of a word and a boolean. With a bool value, the probe's
  insertion_sort_shift_left, BTreeMap from_iter and driftsort callees equal the #115 bodies at the decoded
  destinations (records.json callee_equal true). The probe's VecDeque shrink_to_fit body differs (false).
- 0x2db01c0 is called twice from 0x296a390. It moves the 8-byte value with movsd; the probe uses f64.
- Build model: the probe is an rlib (opt-level 3, 16 codegen units, overflow checks) linked into an
  executable with -Clto=thin, as in RE-001-node115-base-l1map-from-iter. from_vec is marked inline and is
  called from a private inline(never) function in the rlib.

## Inference

- The algorithm is the one of L1Map::from_iter (RE-001-node115-base-l1map-from-iter), taking the Vec
  itself. The map is generic base code, so the windows are credited to foundation; callers only pick types.
- The value types are layout representatives: bool and f64 reproduce the code; the node types may be
  other one-byte and eight-byte float-like types. All names in probe.rs are ours.

## Not established

- The real value types, and the body behind the shrink_to_fit destinations.

## Reproduce

    python3 research/work-items/RE-001-node115-l1map-from-vec/verify.py
    python3 research/work-items/RE-001-node115-l1map-from-vec/verify.py --static
