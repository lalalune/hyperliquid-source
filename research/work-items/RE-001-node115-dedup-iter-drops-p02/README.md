# RE-001 · DedupSortedIter drops of four BTreeMap bulk builds (issue 3906)

Target: Linux x86-64 hl-node #115, sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static only. Every number below is in offline.log or in windows.json.

## Observations

| Function | Bytes | Raw-equal | Caller (bulk_push) | (K, V) stand-in |
|---|---:|---:|---|---|
| 0x1c5a1b0 | 91 | 76 | 0x1d25060 (2,603 B, call at 0x1d25a70) | (Bytes<32>, V91) |
| 0x1c5b380 | 91 | 76 | 0x1cfdaf0 (2,784 B, call at 0x1cfe5b5) | (Bytes<48>, V91) |
| 0x1c5a210 | 210 | 187 | 0x1d1fe70 (2,904 B, call at 0x1d209b3) | (String, (Vec<0x90 row with a String at +0x20>, [u64; 11])) |
| 0x1c5b150 | 244 | 222 | 0x1cfb3a0 (2,159 B, calls at 0x1cfb7cc, 0x1cfbbfa) | (Bytes<20>, (L1Map<u32, [u64; 11]>, [u64; 24])) |

- The callers are BTreeMap bulk_push bodies (0x1d25060 calls BalancingContext::bulk_steal_left 0x1cbc790 and
  vec::IntoIter::drop). owners.tsv gives sysroot:alloc for all of them. Callers, call sites and registration: callers.py in offline.log.
- Each 91-byte function drops the peeked Option<Option<(K, V)>> (niche test against 0x8000000000000002 on the value
  vector capacity at +0x20), then the vec::IntoIter at +0x68 (K = 0x20 bytes) or +0x78 (K = 0x30 bytes).
  The value drop is called out of line: both target functions call 0x1c5de20 (210 B, an exact copy of the
  registered 0x2438380), which releases an Arc at value+0x38 first and then a vector of 0x168-byte rows at +0.
- 0x1c5a210 frees the String key, the row vector (row String capacity at row+0x20) and calls the IntoIter
  drop at +0x88. Its cleanup pad tests the niche again and calls drop_in_place::<(String, V)> (0x1c54640).
- 0x1c5b150 inlines the L1Map drop: a ring arm frees 0x60-byte entries and a tree arm loops over dying_next
  (0x2448aa0; its only `mov esi, imm32` node size is 1120). The IntoIter is at +0xf8. Inference: read as the
  internal node size, 1120 leaves a 1024-byte leaf and 92 bytes of key + value, so a 4-byte key beside the
  88-byte value (the 0x60 ring stride also fits). Control B tests this.
- The harness (harness/src/lib.rs, the RE-001-node115-alt-l1map-library probe plus the V91 lines at the end)
  compiles drop_in_place::<Peekable<vec::IntoIter<(K, V91)>>>. DedupSortedIter is a private newtype around
  that Peekable, so its drop glue is the same code; alloc does not let the harness name it directly.
- match.py compares every compiled drop_in_place body with every uncompared .text FDE of the same size. It
  matched exactly these four, with every byte outside the relocation fields equal. No reference contradicts
  the target (windows.json destinations; the IntoIter drop 0x2828de0 called by 0x1c5b150 is not registered).

## Controls (offline.log; controls.sh builds edited copies of the harness)

- A: without taking the address of drop_in_place::<(String, ..)>, 0x1c5a210 no longer matches (3 windows, 426 B).
- B: with a u64 key in the 244-byte type, 0x1c5b150 no longer matches (392 B).
- C: without the second consumer collect_words11 of BTreeMap<u32, [u64; 11]>, 0x1c5b150 no longer matches (392 B):
  its BTreeMap drop is then called, not inlined (the effect noted in shared findings).
- With CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 only one 91-byte window remains. A minimal crate with only the two
  91-byte drop references inlined the value drop during development (not committed, not logged, not evidence).
- collect_words11 and the address-taken tuple drop are build devices for the inlining decisions, not claims
  about node code.

## Inference and limits

- K and V are layout stand-ins. Our V91 drop is 0x86 = 134 B (offline.log, nm) and not the 210 B body of 0x1c5de20, and the row payload
  drop (0x2309b80 in the target, 4,242 B) is not reproduced. Only the four DedupSortedIter drops are
  claimed. The application types and the owner of the value type are not identified.
- Registered as foundation with dependency rust-alloc (compiler drop glue of an alloc type). Relocation
  fields are masked and no linked image is claimed.

## Reproduce

    DEDUP_OUT=BUILD python3 research/work-items/RE-001-node115-dedup-iter-drops-p02/match.py --build --match --check
    bash research/work-items/RE-001-node115-dedup-iter-drops-p02/controls.sh BUILD   (rewrites windows.json; run the line above after it)
    python3 tools/run_tests.py --only test_dedup_iter_drops_p02_115.py

2026-12-23 owner fix (RE-002-node115-core-owner-corrections-4): the core::ptr::drop_in_place glue window(s) 0x1c5a1b0, 0x1c5a210, 0x1c5b150, 0x1c5b380 are now tagged dependency rust-core instead of rust-alloc (registry rule: drop glue is rust-core). The other windows of this packet keep their tags. No extent, body, relocation, label or count changed.
