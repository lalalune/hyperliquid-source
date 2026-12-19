# RE-009 #3923 — drop glue of the ABCI batch-runner row column enum (2 windows, 718 B)

Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static analysis and independently compiled code only; the node did not run.

## Result

The two 359-byte FDEs 0x2781f30 and 0x2c9f490 are byte-identical apart from relocation fields. The probe
compiles core::ptr::drop_in_place::<Col> to 359 bytes; harness census over every node FDE of that size
finds exactly these two, and both compare 339 of 339 bytes outside the five relocation fields equal, with
every call and GOT field bound to the same destination as the compiled relocation (records.json). Two
builds give the same body (offline.log).

## Observed in #115

- Callers: 0x2825da0 (vec::IntoIter drop, element stride 0x130, calls 0x277eab0 on the row then this drop
  on row+0xf0), 0x28235c0 and 0x231b820 (abci parallel batch runner), 0x2c70fe0 and 0x2c9b570.
- The value is byte-tagged: tags 0..15 go through a 16-entry jump table and larger tags need no drop.
- Tags with drops: 0 Vec of 48-byte elements (byte tag; tags of 4 or more own a buffer at +8);
  1 Vec of 24-byte Option<String>-like elements (dealloc when cap > 0 as signed); 3 Vec of 8-byte elements;
  4 and 5 Option<String>-like at +8 (niche i64::MIN); 12 Vec<String>; 15 String or Vec<u8> at +8.
  All other tags have no drop.

## Inferred, not observed

- probe/src/main.rs is a layout model: the names Col, Cell and the POD payloads are stand-ins. What the
  comparison fixes is the drop behaviour per tag, the element sizes and that some variant uses the
  bytes right after the tag (a variant with u8/u32 fields there turns the qword tag load into movzx byte).
  At least 17 variants exist; the model has 20.
- Codegen units: the body matches with codegen-units = 2 only. With 16 the probe emits 401 B (no
  match), with 1 it emits 359 B with a different register assignment (no match); both are in offline.log.
- Ownership: the owner table has no rule for these two; every identified caller is ABCI batch-runner
  code, so the windows are registered as component abci, dependency rust-core (compiler drop glue).

## Reproduce

    python3 research/work-items/RE-009-node115-abci-row-column-drop/check.py --out SCRATCH
