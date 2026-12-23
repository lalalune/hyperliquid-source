# RE-001 node 115: eleven more row-copy closures of VecDeque::clone

Node 115 only, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Issue #3913 (fees part list
fees-p01, where address proximity had allocated these functions; they are not fees code).

**Result.** One probe crate emits 10 functions that equal 11 complete .eh_frame FDEs (3,429 bytes) with no registered
window at discovery. Every byte outside a relocation field, every exception table and every referenced constant is
equal; the 76 operand fields resolve consistently in the node (one symbol, one destination). The code is the closure
that VecDeque::clone maps over the source rows (core map_fold / FnMut::call_mut), so every window is tagged
dependency rust-core under foundation and none counts as first-party code.

| Window | Bytes | Row stand-in (types.rs) |
| --- | ---: | --- |
| 0x5619390 | 262 | ([u64; 3], R5) |
| 0x5619840 | 346 | ([u64; 8], Q7) |
| 0x56199a0 | 235 | R2 |
| 0x5619b40 | 272 | ([u64; 3], T3) |
| 0x561c640 | 303 | (u64, Q6) |
| 0x561ccc0 | 583 | (Act, P2) |
| 0x561d1c0 | 305 | ([u64; 4], Q7) |
| 0x561d300 | 262 | ([u64; 2], Vec<W4>) |
| 0x561d410 | 260 | ([u64; 3], R2) |
| 0x561d640 | 298 | ([u64; 4], Q6) |
| 0x561d770 | 303 | (u64, Q6), same body as 0x561c640 |

## Observations

- In 0x561c640, 0x561d640, 0x561d1c0 and 0x5619840 #115 copies a 32-byte payload only when a tag is 0 and otherwise stores
  tag 1 alone. Result<[u8; 32], ()> (byte tag) and Result<[u64; 4], ()> (word tag) give exactly that code. A derived
  two-variant enum with the same layout gave a branchless 33-byte copy instead in a scratch
  probe build (not recorded in this packet).
- 0x561d300 copies the Vec element by element, so the element is Clone but not Copy (W4).
- 0x561ccc0 calls the 0xf0-byte key's clone (0x565a210). With (Act, P2) as the only Act row a scratch build inlined
  that clone; three more rows with an Act key ((Act, M1), (Act, M2), (Act, MN))
  keep it out of line. Those rows are a build device only, not recovered code.

## Unknowns

- Types are layout stand-ins reused from RE-010-i3919-exchange-l1map-row-clones (L1Map, A, Act, P2) plus the rows above.
  A match fixes sizes, offsets, tag handling and copy order, not the type names or the owning crate.
- Callees are not checked against the functions the probe calls; only the consistency of each symbol's destination is.
- Not matched (scratch builds only, nothing recorded): 0x561c770 (537 bytes), where rows ([u64; 4], P12) come close but
  #115 builds the key and the first map in one 64-byte temporary, so the row probably nests them; 0x561d8a0 (468
  bytes), where rows of the action key and one map are much shorter. 0x561e320 (572 bytes): rows (u64, S4) give a
  closure that calls the String clones where #115 inlines them. 0x561c990, 0x561de40 and 0x56192e0 were not attempted.

This packet closes no gate.

## Reproduction

    python3 -B research/work-items/RE-001-node115-row-clones-result-rows/rebuild.py --build BUILD_DIR
    python3 -B research/work-items/RE-001-node115-row-clones-result-rows/rebuild.py
    python3 tools/run_tests.py --only tests/test_node115_row_clones_result_rows.py

The first command compiles the crate with Rust 1.95.0, offline from vendored sources (codegen-units 8, thin LTO,
overflow checks, jemalloc), and fails if a stored body changes. --build DIR --write --discover repeats the search over
FDEs that other packets do not register. Nothing is executed. offline.log has the output of these commands.
