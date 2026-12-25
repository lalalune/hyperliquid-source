# RE-009 (#3923) IntoIter<Option<Error>>::fold for the Vec<Option<String>> reply collect (0x3d3a360)

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static only.

## Result (check.log)

| Target | Function | Bytes | Outside relocations | CFI | LSDA |
|---|---|---:|---:|---|---|
| 0x3d3a360..0x3d3a4f4 | <alloc::vec::IntoIter<Option<E>> as Iterator>::fold (Map closure inlined) | 404 | 372/372, 8 fields | 16/16 rows | 48 bytes raw-equal |

377 of 404 bytes are raw-equal; the other 27 lie inside relocation fields.

## Observations

- 0x3d3a360 is called once, from 0x3d72990 (registered by RE-002-node115-alloc-p04-collect16 as
  Vec<Option<String>>::from_iter over Map<vec::IntoIter<112-byte row>, F>, component action-wire). It walks
  0x70-byte rows; tag 0x1a2 (None) writes the None niche 0x8000000000000000; any other row is copied whole to the
  stack, the reply converter 0x46de430 (registered: Action error reply converter) is called with that copy and a
  byte read through the closure reference, the copy is dropped with the shared Error drop 0x3d57b80, and Some(String)
  is written. The unwind paths drop the IntoIter with 0x3d62d60 (registered, 225 bytes, equal size here).
- crate/src/lib.rs: E is repr(C, align(16)), 0x70 bytes, first field a repr(u16) enum of 418 variants. Two
  findings fix the layout and the closure:
  - with align(8) rustc collects in place (Option<String> fits in the 0x70-byte slot) and the fold frame is
    16 bytes smaller; #115 allocates a fresh 24-byte-element buffer, so the row is 16-aligned (as RE-002-node115-
    alloc-p04-collect16 also found);
  - the byte is read before the row copy only when the closure dereferences it before the match:
    move |r| { let f = *flag; match r { Some(e) => Some(describe(&e, f)), None => None } }.
    r.map(|e| describe(&e, *flag)) gives 407 bytes; the match with *flag inside the arm gives 404 bytes with 46
    bytes different (probe runs in this session, not kept in this packet).
- names2 (a Vec::extend with the same closure type) is kept because it was in the build that matched; it gives
  the fold a second caller.
- What the row type and the byte are in node code is not established beyond the registered names of the callees.
  Callees 0x46de430 and 0x3d57b80 are stand-ins (6-byte functions) and are not claimed.

## Build and owner

cargo +1.95.0 build --release --offline --locked, staticlib, opt-level 3, overflow checks, ThinLTO, 16 codegen units,
tikv-jemallocator 0.6.0 (the crate setup of RE-009-i3923-rayon-collect-reduce-vec-115; rayon stays in Cargo.toml
but is unused). Registered as component action-wire, dependency rust-alloc, as its caller 0x3d72990.

## Reproduce from repository root

    d=research/work-items/RE-009-i3923-error-row-describe-fold-115
    python3 -B $d/check.py | diff - $d/check.log
    python3 -B $d/check.py --write   # rewrites bodies.bin and records.json
    cd $d && sha256sum -c MANIFEST.sha256

offline.log records the commands and outputs behind these numbers.
