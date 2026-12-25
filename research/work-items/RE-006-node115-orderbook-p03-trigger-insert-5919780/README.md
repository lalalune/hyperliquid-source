RE-006 #3915 · Waiting trigger insertion pair 0x5919780 / 0x5919fc0 (matched)
=============================================================================

Orderbook. Static Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF VAs, exclusive ends.
Both complete FDE extents are reproduced: 2,109 bytes each, 0 bytes differ outside 41 relocation fields, and the
placed bodies equal the target. This replaces the 2,106-byte extent-mismatch candidates under the same window ids.

Reproduce (rustc 1.95.0, Python 3 with capstone and pyelftools, target materialised):

    p=research/work-items/RE-006-node115-orderbook-p03-trigger-insert-5919780
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    python3 "$p/record.py" --out "$TMPDIR/ins"
    python3 -m unittest tests.test_orderbook_p03_trigger_insert_5919780_115

[offline.log](offline.log) holds the raw output. No captured code is run; the only built code that runs is the
source's own boundary test of the asset code.

Observations (from the #115 disassembly)
----------------------------------------

The two FDEs [0x5919780,0x5919fbd) and [0x5919fc0,0x591a7fd) have 434 instructions each. They are the same code
except for every field of the sixth argument from +0x70 on, which sits 0xb70 bytes lower in the second copy
(counts +0x15a8 / +0xa38, dex table +0x1338 / +0x7c8, flag +0x170a / +0xb9a), and the gate callee
(0x5495680 / 0x5495210). Every other direct callee is shared. Callers are 0x5568cf1 and 0x5569271
(see RE-006-i3915-insert-gates).

Arguments: RDI result (112 bytes, u16 tag; 40 are written here), RSI book, RDX market, RCX the 0xd8-byte waiting order by pointer,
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

[insert.rs](insert.rs) is one generic `insert<const N>` instantiated for both layouts; [types.rs](types.rs) holds the
layout projections as an upstream crate. Names (WrongMarket, UserTooMany, TooMany, Gate, NoDex, Placement, Flush) are
inferred. Book, Terms, Trig, Waiting, UserState and L1Map follow RE-006-node115-orderbook-p03-modify-58f9270; Row and
the tag-3 event follow the MIT RE-006-i3915-levelperp/event.rs.

What the match depends on, and what supports it:

| Property | Support |
|---|---|
| The error is 112 bytes with alignment 16 | Read from #115: the Debug vtable at 0x648c5f8 is {0x44e0810, 112, 16, 0x46ef6d0} |
| The flag and 32 bytes at +0x100 are one `Option<[u8; 32]>` | The payload is at the odd offset +0x101; written that way the store order matches |
| `user` is declared before the clock although the clock is laid out first | rustc sorts the clock first when its date has a niche (NonZeroI32) |
| The gate selector is a named local of 32 bytes | It has its own stack slot, shared with nothing; the temporary form is a negative control |
| Children of the replaced order are released first, then the rest | Loads of both variants are merged before the first free |
| Asset arm for +100,000 is cold; first test is market / 10,000 == 0 | `cmp 0x270f; ja` and the out-of-line arm; the cold hint is also in RE-006-node115-i3915-pair-a/admission.rs |
| The failing unwrap is at l1/src/dex_registry/clearinghouses.rs:11:29 | Location 0x648b990 in #115. insert.rs has the lookup inline, so its own Location differs |

Assumptions that are not inferred to be original source: 2 codegen units, the type names, `Op` (it only makes the
error drop able to unwind, as the cleanup pad at +0x7e7 shows), the 0x60-byte payload `Wide`, and the unchecked index
after the explicit bounds test.

Comparison scope
----------------

Callees are opaque local `#[inline(never)]` stubs. Their bodies are not compared here; `hash_user` is a stand-in, not
the algorithm of 0x4ef4560. record.py checks that each destination is an FDE start, a GOT slot with the expected
symbol or function, or the expected constant, and that the relocated call fields of #115 lead there. Which stub stands
for which callee follows from position and argument registers.

Unwind: the CIE is equal. The 124-byte LSDA differs in two bytes: the call-site record of 0x421dc00 starts at +0x5ed in
the build and at +0x5e5 in #115 (one call-site start and the length of that record). Seven source variants of that call
did not move it. This gap is outside the function extent and is not closed.

Negative controls: 16 codegen units (2,157 bytes), an error without an aligned payload (2,137 bytes), the selector as a
temporary (2,109 bytes, different body).

Unknowns: the real names and full layouts of the exchange and the stats value, the remaining error variants, and which
market kinds the two exchange layouts serve.
