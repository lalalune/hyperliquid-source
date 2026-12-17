# RE-004-node115-rule-h-retire

Rule (h) follow-up for the assets component of Linux x86-64 node #115 (SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), issue #3908.

The gate review RE-001-node115-gate-review-s4 lists 33 first-party assets twin windows (27,141 B) whose
rule (h) verdict in RE-001-node115-rule-h-cgu-copy-split/split.json is `different`. This packet checks
each of them again with its own code (`check.py`) and removes from the registry the ones that check
confirms. It adds no window and flips no gate.

## Method: check.py

For each twin and its reference window (both from split.json), both node #115 bodies are decoded with
capstone, and every PC-relative operand (rel32 call/jmp/jcc and RIP-relative memory) is resolved to its
destination in each body. A site is equal when both destinations are equal, or both are the same offset
inside their own window. Otherwise:

- code: copy when both destinations are `.text` FDE starts with equal lengths and their bodies are equal
  after zeroing rel32 immediates and RIP displacements, one level deep; else different;
- data: the 8 words at each destination with `.rela.dyn` applied. A differing pointer word is a copy when
  it points to two code copies as above, or when the next word is an equal length below 4096 and the
  bytes at both pointers are equal over that length: the same `&str` literal emitted twice. Anything else
  is different.

A window is different when any site is different. `retire.py` removes those windows from
`research/byte-windows.json` and `research/byte-windows/fp-assets.json` and keeps the full removed
records in `retired.json`, so `check.py` can still be rerun after the retirement.

## Observations: offline.log

| family / packet | different, retired | copy-equivalent, kept |
|---|---:|---:|
| alt-decode2 / RE-008-alt-staking-decoders | 11 / 4,312 B | 5 / 1,960 B |
| alt-decode5 / RE-008-alt-epoch-records | 2 / 13,454 B | 0 |
| fp-i3908-assets-rmp-w3 / RE-004-i3908-assets-rmp-serializers-wave3 | 11 / 5,567 B | 0 |
| fp-i3908-b16 / RE-004-i3908-b16-token-flag-maps | 1 / 618 B | 0 |
| fp-i3908-b5 / RE-004-i3908-b5-prices-at-precision | 2 / 859 B | 0 |
| re004-wei-settle / RE-004-node115-wei-two-leg-settle | 1 / 371 B | 0 |
| **total** | **28 / 25,181 B** | **5 / 1,960 B** |

- All 33 bodies are equal to their reference after masking (`masked_equal True`), so the windows were
  credited only through relocation masking.
- Retired examples: wei-settle 0x55debb0 calls 0x55e16d0 (8,338 B) where its reference calls 0x2c62820
  (8,258 B); rmp-w3 twins call 0x57ce100 (735 B) where the references call 0x25e7670 (713 B), and load
  other literals; b5 0x5a00b00 calls 0x57e1600 (842 B) against 0x277e390 (755 B); the alt-decode5
  twins have 7 and 1 different callees.
- alt-decode2: the `+0x69` site is a `&str` that points to three different addresses holding the same
  27-byte literal `failed to fill whole buffer`. split.py counts it data-different because the first
  pointer byte differs; here it is a literal copy. In 11 of the 16 windows the `+0x87` site is a vtable
  whose word 7 is a 25-byte function 0x4229400 against a 141-byte one 0x25ebbb0 in the reference, so
  they stay different. In the other 5 every site is equal or a copy, so they stay registered.

## Inferences

- The 28 retired windows reuse another window source while reaching different callees or data, which
  rule (h) does not allow. Their bytes were never produced by a build of their own source.
- The 5 kept alt-decode2 windows differ from their reference only by CGU copies: code copies and a
  duplicated literal. They count as copy-equivalent, which the gate review does not treat as a blocker;
  whether CGU copies may share one source is still the owner decision under #3929.

## Unknowns

- Code copies are compared one level deep, as in split.py.
- The data compare reads 64 bytes; an object longer than that could still differ further on.
- Absolute R_X86_64_64 and TLS fields inside the windows are not compared.
- Rebuilding the retired functions from their own source, to win the bytes back, is not attempted here.

## Files

- `check.py`: the check above; `--json verdicts.json` writes `verdicts.json`.
- `retire.py`: removes the different windows from the registry; `retired.json` holds the removed records.
- `offline.log`: commands and outputs before and after the retirement, spot checks, tests.
- `tests/test_assets_rule_h_retire_115.py`: reruns the check and asserts the registry state.
