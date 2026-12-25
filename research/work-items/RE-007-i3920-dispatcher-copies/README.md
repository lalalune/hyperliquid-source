# RE-007 · #3920 · Do the three copies of the deploy dispatcher do the same?

Node #115 has the HIP-3 deploy dispatcher three times: `0x2c47660`,
`0x55aca20` and `0x55b2720`. Earlier packets ran only the first. Do the other
two give the same results?

- Component ID: `dex-registry` (issue #3920).
- Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  All addresses are ELF VAs.
- Source commit / reference commit: base `05d097a53e245681c93c16fc91c28a632e293861`. No reference source.
- Claim status:
  - Observation: the runs that [`verify.py`](verify.py) makes of the target
    bytes in `tools/x86_115.py`. The captured node is never executed.
  - Open: see Limits.
- Tools: Python 3.12.3.

## Answer

Yes, for the seven actions below. Both copies give every record that
`0x2c47660` gives, byte for byte in the packet's own `oracle.tsv`:

| packet | raw tag | records |
| --- | --- | --- |
| [set-fee-recipient](../RE-007-i3920-set-fee-recipient/README.md) | 5 | 84 |
| [set-margin-modes](../RE-007-i3920-set-margin-modes/README.md) | 12 | 57 |
| [set-funding-values](../RE-007-i3920-set-funding-values/README.md) | 8, 9, 10 | 142 |
| [set-margin-table-ids](../RE-007-i3920-set-margin-table-ids/README.md) | 6 | 79 |
| [set-sub-deployers-action](../RE-010-node115-set-sub-deployers-action/README.md) | 11 | 29 |

That covers results, status numbers, texts, the values written, and the runs in
which the margin table writer panics.

One difference is in the input. `0x55b2720` takes the same exchange image as
`0x2c47660`. In `0x55aca20` the fields from +0x7c0 on stand 0xb70 bytes later:
the DEX rows are at +0x1330, while the spot clearinghouse and the account-class
flags +0x7b8 and +0x7b9 keep their place. The gap was filled with 0xee; no run
changed it, and the results do not depend on it.

So the Rust functions of these actions in `src/dex-registry` stand for all
three copies. This closes the limit "the two other copies were not run" of the
four `RE-007` packets above.

## Evidence

- Change types: non-ui
- [`bodies.tsv`](bodies.tsv): the 136 function bodies that ran under each copy,
  with extent and SHA-256; 127 are the same functions in both.
- [`offline.log`](offline.log): the output of `verify.py`.
- Controls, per copy and packet: `verify.py` changes each action number
  (`mov cl, imm8`) that the packet reaches in the copy. At least one changes
  records in every packet. With the layout of the other copy, 52 and 53 of the
  57 margin-mode records change.

## Reproduce

From the repository root, with the target in place:

```sh
p=research/work-items/RE-007-i3920-dispatcher-copies
python3 -B $p/verify.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

## Limits

- The other actions of the dispatcher were not run in the copies, among them
  `registerAsset`, `haltTrading`, `setOpenInterestCaps` and `disableDex`.
- The admission step in front of the two copies was not run.
- What the 0xb70 bytes in the image of `0x55aca20` hold is not shown.
- No Rust change, no window and no progress gate.

Next: the `registerAsset` records of RE-007-i3920-register-asset-dispatch on
both copies; that packet has another harness.
