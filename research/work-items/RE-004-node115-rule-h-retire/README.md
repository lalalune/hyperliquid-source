# RE-004-node115-rule-h-retire

Rule (h) follow-up for the assets component of Linux x86-64 node #115 (SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), issue #3908.

The gate review RE-001-node115-gate-review-s4 lists 33 first-party assets twin windows (27,141 B) whose
rule (h) verdict in RE-001-node115-rule-h-cgu-copy-split/split.json is `different`, and 4 (1,666 B) whose
verdict is `ambiguous` (split.json at da99cd100b). The split rerun 754d6ad17f adds two more different
rmp-w4 twins (566 B). `pairs.json` freezes these 39 pairs with the split commit that listed each one, so the
check does not move when split.json is regenerated. This packet checks
each of them again with its own code (`check.py`) and removes from the registry the ones that check
confirms. It adds no window and flips no gate.

## Method: check.py

For each twin and its reference window (both from split.json), both node #115 bodies are decoded with
capstone, and every PC-relative operand (rel32 call/jmp/jcc and RIP-relative memory) is resolved to its
destination in each body. A site is equal when both destinations are equal, or both are the same offset
inside their own window. Otherwise:

- code: copy when both destinations are `.text` FDE starts with equal lengths, their bodies are equal
  after zeroing rel32 immediates and RIP displacements, and every site of the two callees compares equal
  one level further down (depth 2 from the window); else different;
- data: the 8 words at each destination with `.rela.dyn` applied. A differing pointer word is a copy when
  it points to two functions that compare as code copies at the next depth, or when the next word is an equal length below 4096 and the
  bytes at both pointers are equal over that length: the same `&str` literal emitted twice. Anything else
  is different.

A window is different when any site is different. `retire.py` removes those windows from
`research/byte-windows.json` and `research/byte-windows/fp-assets.json` and keeps the full removed
records in `retired.json`, so `check.py` can still be rerun after the retirement.

## Observations: offline.log

| family / packet | retired |
|---|---:|
| alt-decode2 / RE-008-alt-staking-decoders | 19 / 7,448 B |
| alt-decode5 / RE-008-alt-epoch-records | 2 / 13,454 B |
| fp-i3908-assets-rmp-w3 / RE-004-i3908-assets-rmp-serializers-wave3 | 11 / 5,567 B |
| fp-i3908-b16 / RE-004-i3908-b16-token-flag-maps | 1 / 618 B |
| fp-i3908-b5 / RE-004-i3908-b5-prices-at-precision | 2 / 859 B |
| re004-wei-settle / RE-004-node115-wei-two-leg-settle | 1 / 371 B |
| re004-qtyagg / RE-004-node115-qty-aggregate-ratio | 1 / 490 B |
| fp-i3908-assets-rmp-w4 / RE-004-i3908-assets-rmp-serializers-wave4 | 2 / 566 B |
| **total** | **39 / 29,373 B** |

- All 39 bodies are equal to their reference after masking (`masked_equal True`), so the windows were
  credited only through relocation masking.
- Retired examples: wei-settle 0x55debb0 calls 0x55e16d0 (8,338 B) where its reference calls 0x2c62820
  (8,258 B); rmp-w3 twins call 0x57ce100 (735 B) where the references call 0x25e7670 (713 B), and load
  other literals; b5 0x5a00b00 calls 0x57e1600 (842 B) against 0x277e390 (755 B); the alt-decode5
  twins have 7 and 1 different callees.
- alt-decode2: the `+0x69` site is a `&str` that points to different addresses holding the same
  27-byte literal `failed to fill whole buffer` (a duplicated literal, counted as a copy here). The
  `+0x87` site is a vtable. In 14 windows a slot points to a 25-byte function that writes another literal
  (0x4229400 writes a 22-byte literal, the reference 0x25ebbb0 is 141 B with format arguments). In the other
  5 (41fb6d0, 41fbd60, 4d61300, 4d61a50, 50b3910) the vtable functions are masked copies of the reference
  ones, but one level down they load other type names: `i64 for Ntli` / `u64 for Ntl` / `u64 for Sz` / `u64 for Wei` where
  the reference loads `i64 for Szi` / `u64 for Wei`. They are the same decoder over other quantity types.
- rmp-w4 0x5b68120 and 0x5b683d0 call 0x57cf860 (1,201 B) where their references call 0x41c6110
  (1,270 B), and 0x5b683d0 loads another literal.
- The split rerun 754d6ad17f follows `&str` pointers one level and calls the 5 alt-decode2 windows above
  copy-equivalent; that agrees with the depth-1 pass here. The type names that differ sit one level
  further down, inside the vtable functions.
- qtyagg 0x5afb3b0: its panic Location table at 0x64bc890 names `l1/src/bridge2.rs` where the reference
  0x22f0280 names `l1/src/clearinghouse/oracle/oracle.rs`.

## Inferences

- The 39 retired windows reuse another window source while reaching different callees or data, which
  rule (h) does not allow. Their bytes were never produced by a build of their own source.
- Correction: the first version of this packet (fdca652008) compared callees one level deep and kept the 5
  alt-decode2 windows above as copy-equivalent. Comparing one level further shows other literals, so they
  are retired here too, with the 4 windows split.py calls ambiguous.

## Unknowns

- Callees are compared two levels deep; a difference three or more calls down is not seen.
- The data compare reads 64 bytes; an object longer than that could still differ further on.
- Absolute R_X86_64_64 and TLS fields inside the windows are not compared.
- Rebuilding the retired functions from their own source, to win the bytes back, is not attempted here.

## Files

- `pairs.json`: the 39 twin / reference pairs and the split commit that listed each.
- `check.py`: the check above; `--json verdicts.json` writes `verdicts.json`.
- `retire.py`: removes the different windows from the registry; `retired.json` holds the removed records.
- `offline.log`: commands and outputs of all passes (depth 1 in fdca652008, depth 2 in b3b9a02fef, then pairs.json), spot checks, tests.
- `tests/test_assets_rule_h_retire_115.py`: reruns the check and asserts the registry state.

## Correction (#11355)

`check.py` reads 8 words at every data referent and does not stop where the object ends. Two of its verdicts
are wrong for that reason; the text above, `check.py` and `verdicts.json` are kept as they were.

- 0x5afb3b0 reads past a 24-byte panic Location; its Locations are `l1/src/qtys/mod.rs:831` and `:833`, like
  the reference's (RE-001-node115-exact-copy-registration, now `node115-xcopy-5afb3b0`).
- 0x41fbd60 and 0x4d61a50 (784 B) are copies of 0x25cdde0: their 32-byte vtables hold one method that loads
  `u64 for WeiPriv` (0x43df38), as the reference's does. The 64-byte read takes in the next vtable, whose
  method loads `i64 for SziPriv` on the reference side, and reads the 19- and 16-byte functions that LEAs
  name as raw data. The sentence above that these two load other type names is wrong; for 41fb6d0, 4d61300
  and 50b3910 it holds. Both windows are registered today as `node115-alt-decode7-*` by
  RE-008-alt-global-votes.
- The other 36 verdicts (28,099 B) hold with object-bounded data and depth 6.

Evidence: [RE-001-node115-rule-h-retire-review](../RE-001-node115-rule-h-retire-review/README.md).
