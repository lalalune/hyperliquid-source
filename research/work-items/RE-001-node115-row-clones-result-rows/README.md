# RE-001 node 115: thirteen more row-copy closures of VecDeque::clone

Node 115 only, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Issue #3913 (fees part list
fees-p01, where address proximity had allocated these functions; they are not fees code).

**Result.** One probe crate emits 12 functions that equal 13 complete .eh_frame FDEs (4,065 bytes) with no registered
window at discovery. Every byte outside a relocation field, every exception table and every referenced constant is
equal; the 89 operand fields resolve consistently in the node (one symbol, one destination). The code is the closure
that VecDeque::clone maps over the source rows (core map_fold / FnMut::call_mut), so every window is tagged
dependency rust-core under foundation and none counts as first-party code.

| Window | Bytes | Row stand-in (types.rs) |
| --- | ---: | --- |
| 0x5619390 | 262 | ([u64; 3], R5) |
| 0x5619840 | 346 | ([u64; 8], Q7) |
| 0x56199a0 | 235 | R2 |
| 0x5619a90 | 168 | S1 (three generic groups, see below) |
| 0x5619b40 | 272 | ([u64; 3], T3) |
| 0x561c640 | 303 | (u64, Q6) |
| 0x561ccc0 | 583 | (Act, P2) |
| 0x561d1c0 | 305 | ([u64; 4], Q7) |
| 0x561d300 | 262 | ([u64; 2], Vec<W4>) |
| 0x561d410 | 260 | ([u64; 3], R2) |
| 0x561d640 | 298 | ([u64; 4], Q6) |
| 0x561d770 | 303 | (u64, Q6), same body as 0x561c640 |
| 0x561d8a0 | 468 | ActRow = repr(C) (Option<ActW>, M1) |

## Observations

- In 0x561c640, 0x561d640, 0x561d1c0 and 0x5619840 #115 copies a 32-byte payload only when a tag is 0 and otherwise stores
  tag 1 alone. Result<[u8; 32], ()> (byte tag) and Result<[u64; 4], ()> (word tag) give exactly that code. A derived
  two-variant enum with the same layout gave a branchless 33-byte copy instead in a scratch
  probe build (not recorded in this packet).
- 0x561d300 copies the Vec element by element, so the element is Clone but not Copy (W4).
- 0x561ccc0 calls the 0xf0-byte key's clone (0x565a210). With (Act, P2) as the only Act row a scratch build inlined
  that clone; three more rows with an Act key ((Act, M1), (Act, M2), (Act, MN))
  keep it out of line. Those rows are a build device only, not recovered code.
- 0x5619a90 (0x60-byte rows) loads u8 0x10, u16 0x38, u8 0x3a, f64 0x28, u64 0x30, u64 0x40 before the stores and copies
  the 16-byte pieces at 0x00, 0x18 and the 20 bytes at 0x48 at store time. No flat struct has this layout and this
  clone order. Three generic groups give it: GenK<(u64,u64), u8>, GenG<(u64,u64), u16, u8, f64, u64> declared b, d, e,
  f, c (laid out b, f, c, d, e) and GenT<u64, A>, inside a repr(C) row S1. A generic derived clone stays field-wise in
  declaration order. The same fields as a non-generic struct collapse to one aggregate copy, and in scratch builds
  that copy includes padding. Inference: the real row nests generic structs, but the 0x5619a90 match fixes only their
  layout and clone order, not their names. Added after the first eleven, which still build to the same bytes.
- 0x561d8a0 (0x110-byte rows) clones an optional 0xf0-byte action key (None = tag 0x86, clone 0x565a210 out of line)
  into a stack temporary, copies it with memcpy (0xf0 bytes, GOT call) into the row temporary, clones the L1Map at
  0xf0 (ring clone 0x583df00 or tree clone_subtree 0x5230300) and copies the row out. A plain (Option<Act>, M1) row
  puts the map first; repr(C) keeps the key at offset 0. With the Act stand-in #115 still differed in one instruction:
  it stores the None tag as a qword, the stand-in as a dword. Act puts a u32 in bytes 4..8 of some variants. ActW is
  Act with those fields widened to u64 (T0([u64; 29]), V* (Vec, u64)), so the tag word is free and the store is a qword.
  Inference (not proven): the real action key keeps no field in bytes 4..8 of any variant. Rows (ActW, M1), (Option<ActW>, M2) and
  (ActW, MN) are company only, like the Act rows. Added after the first twelve, which still build to the same bytes.

## Unknowns

- Types are layout stand-ins reused from RE-010-i3919-exchange-l1map-row-clones (L1Map, A, Act, P2) plus the rows above.
  A match fixes sizes, offsets, tag handling and copy order, not the type names or the owning crate.
- Callees are not checked against the functions the probe calls; only the consistency of each symbol's destination is.
- Not matched (scratch builds only, nothing recorded): 0x561c770 (537 bytes), where rows ([u64; 4], P12) come close but
  #115 builds the key and the first map in one 64-byte temporary, so the row probably nests them; 0x561e320 (572 bytes): rows (u64, S4) give a
  closure that calls the String clones where #115 inlines them. 0x561c990 and 0x561de40: scratch builds gave no close candidate. 0x56192e0 (173 bytes, 0x70-byte rows):
  the same generic-group device reproduces the first 24 instructions in a scratch build (k (u64,u64), G<u16,u8,u64,f64,u64>,
  m (u64,u64,u64,u64)). The tail differs: #115 copies u32 0x58, u64 0x50, then 20 bytes at 0x5c as load/store pairs. Plain
  structs give one 32-byte copy and generic ones hoist the loads. 14 instruction lines differ. Not recorded here.

This packet closes no gate.

## Reproduction

    python3 -B research/work-items/RE-001-node115-row-clones-result-rows/rebuild.py --build BUILD_DIR
    python3 -B research/work-items/RE-001-node115-row-clones-result-rows/rebuild.py
    python3 tools/run_tests.py --only tests/test_node115_row_clones_result_rows.py

The first command compiles the crate with Rust 1.95.0, offline from vendored sources (codegen-units 8, thin LTO,
overflow checks, jemalloc), and fails if a stored body changes. --build DIR --write --discover repeats the search over
FDEs that other packets do not register. Nothing is executed. offline.log has the output of these commands.
