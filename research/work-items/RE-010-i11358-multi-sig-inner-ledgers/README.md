# RE-010 #11358: the nonce ring and the Locus `ust` row that the action inside a `multiSig` uses

- Component ID: action admission and multiSig (`src/hl-node/src/block_actions.rs`),
  issue #11358, follow-up of [RE-010-i11358-locus-ust-writers](../RE-010-i11358-locus-ust-writers/README.md)
  and [RE-010-i11358-multi-sig-users](../RE-010-i11358-multi-sig-users/README.md).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the anchors that [`check.py`](check.py) checks
  and the comparison in [`arms.tsv`](arms.tsv); inference where marked.
- Scope: what 0x4d90ee0 hands back for a `multiSig` whose checks pass, how
  0x5921e20 turns that into the signer record, how that record reaches the
  replay admission 0x54848e0, which of its fields select the nonce ring and
  the `ust` row, and how the inner action is then executed. Excluded: whether
  `ust` rows are ever removed ([RE-010-i11358-locus-ust-removal](../RE-010-i11358-locus-ust-removal/README.md)).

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

5. The record that admission reads is the one `0x5921e20` returned. Everything
   happens below `0x5486610`:
   - It first computes the signers of all bundles: `0x548666b` -> `0x564b5f0`
     -> `0x5b5b8f0` -> `0x5b38500` -> `0x5618890` -> `0x564bc00` ->
     `0x5b5c380` -> `0x57c3bc0` -> `0x5b3c230`. That holds the only call of
     `0x5921e20` (`0x5b3c490`) and writes one element of 0x90 bytes per action:
     the action at +0, its index at +0x10, the status at +0x20 and the rest of
     the record at +0x22 (`0x5b3c63b..0x5b3c69b`). For an action whose own
     signature failed, the failure is kept instead (`0x5b3c473`).
   - It then runs the admissions (`0x54866be` -> `0x5961480` -> `0x58679a0`).
     `0x548c8e0` sorts the elements into four groups, copying them whole, and
     `0x5b31fc0` -> `0x5867480` copies each (0x90 bytes to `rsp+0x260`),
     and holds the only call of `0x54848e0` (`0x5867742`), with the action (+0)
     as third and element +0x20, the record, as fourth argument.
   - `check.py` searches .text for every `e8`/`e9` that leads to these functions:
     there are no others, and no relocation names them.
6. Execution. **The path is not the one named on the issue before
   (0x2c12690 -> 0x2bdbaa0).** The engine has two copies of the dispatcher, and
   admission uses the one at `0x54a3a00`:
   - `0x54848e0` passes the account of the record and the action body to
     `0x55f4d60` (`0x5484f38..0x5484f4d`), which passes both to `0x54a3a00`
     (`0x55f50b4`, `0x55f5281`).
   - Entry 52 of its jump table (`0x92695c`) is `0x54a42bd`, which calls
     `0x5536770`. That runs the restriction check for the account, unless
     `0x36c30f0` exempts the *inner* action (`0x5536bba..0x5536bc7`), and the
     two shared gates with the assets of the inner action (`0x5536d3f`,
     `0x5536d8f`, `0x5536dd6`). Then `0x55f99b0` executes the inner action
     (+0x18, `0x5536e0c`) for the same account (`0x5536e0f`), the `multiSigUser`.
   - The copy `0x2bda7c0` -> `0x2c12690` -> `0x2bdbaa0` does the same
     (`0x2c129ee..0x2c129f7`, `0x2bdbab4`, `0x2bdbaba`). Its callers are
     `0x27048a0`, `0x2c69220` and `0x2c71250`, not `0x55f4d60`.
7. `0x55f99b0` calls its own handlers. [`arms.py`](arms.py) compares each with the
   handler of the ordinary action, for both copies (184 rows in `arms.tsv`).
   Behind its gates the ordinary handler either calls the inner handler itself
   (58 arms on the replay path) or makes the same calls and stores the same status
   words (29). Arm 0 (`noop`) calls nothing. Four arms differ under this
   test and were not looked into: 23 `validatorL1Status`, 63 `cUserModify`, 75
   `sendToEvmWithData`, 91 `cDeposit2`. hl-node executes none of them.

## Inferred

- The inner action of a `multiSig` therefore uses the nonce ring of the outer
  signer (the key that signed the outer action), charges the `ust` row of
  `multiSigUser` with the weight of point 4, and has the effect of the same
  action sent by `multiSigUser`. The outer signer needs its own `ust` row
  first (`0x12c`).
- Point 7 compares calls and status words. That inlined copies of the same code
  with the same calls and status words behave alike is an inference.

## Not recovered

The four arms above, and the order of the four groups in point 5 (hl-node runs
the actions of a block in the order of the block).

## Evidence

- Change types: non-ui
- Proof of change: `check.py` authenticates the target and checks 105 anchors
  (27 direct calls, 3 calls through relocated slots, 75 byte strings);
  flipping the last meaningful byte of each breaks exactly that anchor. It also
  finds every direct call of ten functions. `arms.py --check` derives `arms.tsv`
  again, and changing one call or one status word of the inner `tokenDelegate`
  handler changes that arm only. See [offline.log](offline.log).
- Test results: `tests/test_multi_sig_inner_ledgers_115.py` runs both scripts.
- Runtime logs: [offline.log](offline.log). Nothing was executed from the target.

```sh
p=research/work-items/RE-010-i11358-multi-sig-inner-ledgers
python3 -B $p/check.py
python3 -B $p/arms.py --check
python3 -m pytest -q tests/test_multi_sig_inner_ledgers_115.py
shasum -a 256 -c $p/MANIFEST.sha256
```

No registry window, normalization mask, denominator or gate change.
