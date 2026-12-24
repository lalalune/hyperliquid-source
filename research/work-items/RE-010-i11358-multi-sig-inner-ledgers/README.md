# RE-010 #11358: the nonce ring and the Locus `ust` row that the action inside a `multiSig` uses

- Component ID: action admission and multiSig (`src/hl-node/src/block_actions.rs`),
  issue #11358, follow-up of [RE-010-i11358-locus-ust-writers](../RE-010-i11358-locus-ust-writers/README.md)
  and [RE-010-i11358-multi-sig-users](../RE-010-i11358-multi-sig-users/README.md).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the anchors that [`check.py`](check.py) checks;
  inference where marked.
- Scope: what 0x4d90ee0 hands back for a `multiSig` whose checks pass, how
  0x5921e20 turns that into the signer record, and which fields of that
  record the replay admission 0x54848e0 uses for the nonce ring and for the
  `ust` usage row. Excluded: how the inner action body is then executed
  (dispatch 0x55f4d60), and whether `ust` rows are ever removed.

Static only: the ELF is read; nothing was executed.

## Observed in the target

1. `0x4d90ee0` (`rsi` = the `multiSig` action):
   - an inner action with tag `0xba` is `0x121` (`0x4d90f10`);
   - `outerSigner` (action `+0x34`, `0x4d90efe`) must equal the key that
     signed, passed by pointer as the second stack argument
     (`0x4d90f20`), else `0x12b` (`0x4d90f56`);
   - after the tracker lookup (`0x123`, see RE-010-i11358-multi-sig), the
     outer signer (`lea r12, [rsi+0x34]`, `0x4d9110f`) must have a row in
     Locus `ust` (`+0x978` count, hasher keys `+0x9a0/+0x9a8`, hash
     `0x4717440`, lookup `0x3ed26e0`), else `0x12c` (`0x4d9125f`);
   - on success it writes `0x1a2` and `multiSigUser` (action `+0x20`, kept at
     `rsp+0x38` from `0x4d90fc4`) at result `+2` (`0x4d91511..0x4d91525`).
2. `0x5921e20` (`r14` = its fourth argument, the key that signed,
   `0x5921e31`): for tag `0xba` (`0x5921e41`) it copies the key and passes it
   to `0x4d90ee0` (`0x5921e82..0x5921ea0`, call `0x5921ea3`). On `0x1a2`
   (`0x5921ed2`) the returned user becomes the account (`0x5921edd`,
   `0x5921ee6`) and the common path runs (`0x5921ef6` -> `0x59221f1`). Its
   result is `0x1a2` (`0x59222e7`), the account at `+3` and `+0x17`
   (`0x59222bf`, `0x59222c7`) and the key at `+0x2b` (`0x59222d6`,
   `0x59222db`).
3. The replay admission `0x54848e0` takes such a record in `rcx`: the usage
   row it looks up and charges is that of `+3` (`0x548490c`, hashed via
   `rsp+8` at `0x5484a39`); the nonce ring is that of `+0x2b` (`0x548492b`,
   `0x548492f`), looked up in the ring map `+0x3af0` by that key
   (`0x5484b99`, `0x5484ba0`, `0x3be7e80` through slot `0x64e7ee8`,
   `0x5484ba8`). (Its other rules: RE-010-i3912-replay-admission-emulation-115.)
4. The weight of a `multiSig` (`0x3d38680`) is the weight of the inner action
   at `+0x18` (`0x36c5a80` through slot `0x64e4f20`) times the signature count
   at `+0x10`, taken as at least 1, saturating (`0x3d3868e..0x3d3869a`).

## Inferred

- The record that `0x5921e20` returns is the one admission reads: both have
  the status at `+0`, a byte at `+2` and 20-byte addresses at `+3`, `+0x17`,
  `+0x2b`. The call chain between them (`0x5b3c230` calls `0x5921e20`;
  `0x5867480` calls `0x54848e0`) was not followed here. hl-node already
  relies on this split (`Who { signer, account }`, comment at `0x59222b8`).
- So the inner action of a `multiSig` uses the nonce ring of the outer signer
  (the key that signed the outer action) and charges the `ust` row of
  `multiSigUser`, with the weight of point 4. The outer signer needs its own
  `ust` row first (`0x12c`).

## Not recovered

How dispatch `0x55f4d60` runs the inner action and as which user; whether
any `ust` row is ever removed (all 90 keyed accesses in the writer census
are hash plus probe, insert or find-or-insert: 66 `0x4ef4560`/`0x4eff000`,
21 `0x2b6e540`, 3 `0x4717440`/`0x3ed26e0`; removal without a key is not
excluded). `multi_sig()` in hl-node keeps its refusal until both are shown.

## Evidence

- Change types: non-ui
- Proof of change: `check.py` authenticates the target and checks 43 anchors
  (3 direct calls, 2 calls through relocated slots, 38 code byte strings);
  flipping the last meaningful byte of each breaks exactly that anchor. See
  [offline.log](offline.log).
- Test results: `tests/test_multi_sig_inner_ledgers_115.py` runs `check.py`.
- Runtime logs: [offline.log](offline.log). Nothing was executed from the target.

```sh
p=research/work-items/RE-010-i11358-multi-sig-inner-ledgers
python3 -B $p/check.py
python3 -m pytest -q tests/test_multi_sig_inner_ledgers_115.py
shasum -a 256 -c $p/MANIFEST.sha256
```

No registry window, normalization mask, denominator or gate change.
