RE-006 #3915 · Waiting trigger insertion pair 0x5919780 / 0x5919fc0 (partial)
=============================================================================

Orderbook. Static Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF VAs, exclusive ends.
**Partial: neither function is reproduced.** Both windows are unmatched same-extent candidates with unequal lengths.

Reproduce (rustc 1.95.0, Python 3 with capstone and pyelftools, target materialised):

    p=research/work-items/RE-006-node115-orderbook-p03-trigger-insert-5919780
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    python3 "$p/record.py" --out "$TMPDIR/ins"              checks bodies.bin and compiled.json
    python3 "$p/record.py" --out "$TMPDIR/ins" --variants   negative results
    python3 tools/run_tests.py --only tests/test_orderbook_p03_trigger_insert_5919780_115.py

[offline.log](offline.log) holds the raw output behind every number below. Nothing built or captured is run.

Observations (from the #115 disassembly)
----------------------------------------

The two FDEs [0x5919780,0x5919fbd) and [0x5919fc0,0x591a7fd) have 434 instructions each. They are the same code
except for every field of the sixth argument from +0x70 on, which sits 0xb70 bytes lower in the second copy
(counts +0x15a8 / +0xa38, dex table +0x1338 / +0x7c8, flag +0x170a / +0xb9a), and the gate callee
(0x5495680 / 0x5495210). Every other direct callee is shared. Callers are 0x5568cf1 and 0x5569271
(see RE-006-i3915-insert-gates).

Arguments: RDI result (40 bytes, u16 tag), RSI book, RDX market, RCX the 0xd8-byte waiting order by pointer,
R8 user (20 bytes), R9 exchange, stack the event vector (0x2b8-byte events). In order:

1. book +0x110 differs from the market: tag 0x67.
2. Limit (+0x15d0) and total (+0x15d8) are loaded first. A per-user count map (L1Map: VecDeque ring searched by
   0x57f3e50, or BTreeMap<[u8;20],u64> searched inline with memcmp) holding a count above 9: tag 0xe0.
3. Total at least the limit: tag 0xdf.
4. Gate with selector {2, user, order +0xa0}; a result word other than 0x800000000000001b becomes tag 0xc8
   with the 32 result bytes at +8 and an asset code at +4 (market through 9,999; plus 100,000 through
   99,899,999; else 0xffffffff).
5. Clock (12 bytes at +0x60) is read; id = +0x38, then +0x38 saturating += 1.
6. Dex entry (0x510 bytes) at market / 10,000, through Result::unwrap of an error tagged 0x156 (43-byte message,
   drop 0x44e0810 on success).
7. Row 0x58ec4f0(market, &order, id, dex) (0xa8 bytes).
8. Book users entry 0x4dc5eb0 / 0x4da81b0, then 0x4dd7010 inserts (id, order) into the waiting map of that user
   (+0x20); the old Option is dropped inline (tag 3 = None, tag 2 = the shifted variant).
9. Per-user stats: hash 0x4ef4560 with the two hasher words, find 0x4eff000 with (&key, entries ptr, len),
   or-default 0x582c250, then +0x20 saturating += 1. Total saturating += 1. Count map entry 0x4dc85c0 /
   0x4da4fb0, saturating += 1.
10. If the dword at +0 is 1, 0x421dc00(flag +0x170a, +0x28, +8, 0) gives 32 bytes, else zeros.
11. Two events are pushed: tag 3 with row, None, clock, user, true, the 32 bytes, false; then tag 3 with inner
    word 0x8000000000000002. Result tag 0x1a2 with the id at +8.

Interpretation
--------------

[insert.rs](insert.rs) writes this as one generic `insert<const N>` instantiated for both layouts
(`insert_600`, `insert_234`). Names (WrongMarket, UserTooMany, TooMany, Gate, NoDex, Placement, Flush) are
inferred. Book, Terms, Trig, Waiting, UserState and L1Map follow RE-006-node115-orderbook-p03-modify-58f9270;
Row, Clock and the tag-3 event follow the MIT RE-006-i3915-levelperp/event.rs. The 0xc8/0xdf/0xe0/0x67 reading
agrees with RE-006-i3915-insert-gates. Callees are opaque local `#[inline(never)]` stubs, so the call targets
and their bodies are not compared here.

Comparison (offline.log)
------------------------

| Window | Target | Built | Frame T / B | Raw equal bytes | Instr. equal, regs masked | regs + stack masked |
|---|---|---|---|---|---|---|
| 0x5919780 | 2109 | 2106 | 0x528 / 0x4e8 | 213 | 248 / 434 | 331 / 434 |
| 0x5919fc0 | 2109 | 2106 | 0x528 / 0x4e8 | 214 | 248 / 434 | 331 / 434 |

Raw equality counts relocated fields as different (the build leaves them zero).

Known gaps: the count check is tail-duplicated into both lookup paths in the build (one merged compare in the
target); the +100,000 arm of the asset code is out of line in the target; the old-value drop uses cmove in the
target and sete-indexed loads in the build; Vec::push grows through the GOT in the target and through a local
grow_one in the build; the build frame is 0x40 smaller. Negative results (--variants): codegen units 1, 2, 3, 5,
16 (3 and above give 2047 B with 282 / 434 masked), a range-match and a try_from asset code, `>= 10`, and
reading the caps after the lookup (2055 B, 260 / 434).

Unknowns: the real names and full layouts of the exchange, the error type of the gate and the stats value; which
market kinds the two exchange layouts serve.
