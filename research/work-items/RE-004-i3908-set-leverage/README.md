# RE-004 #3908: leverage of a position (0x4203000)

Component `assets`, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Bounded question: can the complete FDE `0x4203000..0x420331e` be rebuilt from independent Rust? No gate changes.
`RE-007-node115-risk-position-close` had tried 13 forms of this function without a match.

## Result

One first-party FDE, 798 B, with no difference outside relocation fields (760 B raw-equal). All 11 relocation fields
refer to the expected destination.

## Observed

- Arguments: a book of positions, an asset, the perp metadata, optional totals per asset, a context with a 20-byte key
  and an optional sink, and a record of three references (a `u32`, a bool and a `u32`).
- The position is found or made with the default leverage. A new one counts as size 0 and divisor 0.
- The first `u32` is stored at `+0x38`. The bool and the second `u32` select the leverage at `+0x00`: tag 0 with the
  value, or tag 1 with the value and an `i64` at `+0x08`. That `i64` is kept if the tag was already 1, otherwise it is 0.
- `0x4206f70` receives the old and the current size. If there is a sink and the value changed, `0x44831a0` receives the
  key, the asset and the new value.

## Source shape

- The old leverage is copied before its tag is tested. Testing the tag in place gives the same length but differs in
  three bytes at `+0x248`: `cmp byte [rax], 0` instead of `cmp dword [rax], 1`. `census.py --build` checks this as a control.
- The tag is tested on its own (`matches!`) and each of the four cases assigns the whole leverage.
- Unlike in the three siblings of that packet, an old divisor of zero has no test of its own.

## Limits

- The crate is the netting writeback crate of `RE-007-risk-netting-115`, built as in `RE-007-node115-risk-position-close`,
  including its `-enable-gvn-hoist` flags. The original build options are unknown.
- Names are inferences, including "leverage", "cross", "isolated" and "raw_usd". The callees are boundaries here.
- There is no unit test of the behaviour: the crate is only compiled to objects, and nothing of it is run.

## Reproduce

From the repository root, with rustc and cargo 1.95.0 and Python 3 with pyelftools:

```sh
python3 -B research/work-items/RE-004-i3908-set-leverage/census.py --build    # two builds and the control form
python3 -B research/work-items/RE-004-i3908-set-leverage/census.py --verify
python3 -m unittest tests.test_assets_i3908_set_leverage_115
```

[offline.log](offline.log) is the output of `--build`. The packet adds no lockfile. The test flips one bit outside and
inside the relocation fields as negative controls. The captured node was only read, never executed. MIT.
