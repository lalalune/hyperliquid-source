# RE-006 #3915 · Reply to one slice of a perpetual TWAP, order-book copies

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source gives `0x5a11d90..0x5a124cc` and `0x5a131d0..0x5a1390c`? Neither had a comparison window.

| FDE | Bytes | Raw-equal | Outside fields |
|---|---:|---:|---:|
| `0x5a11d90..0x5a124cc` | 1,852 | 1,732 | 1,704/1,704 |
| `0x5a131d0..0x5a1390c` | 1,852 | 1,731 | 1,704/1,704 |

## Findings

- Both are the function matched as `0x2d2fa80` in the [slice reply packet](../RE-001-i3906-foundation-dec24-wave25/): find the running
  order of a user, add the filled size and limit of the reply, go on with the next slice (`0x5a13910`, `0x5a145d0`), or record the
  failure and remove the order.
- The two copies differ in the state that they read: the exchanges lie at `+0x1330` in the first and at `+0x7c0` in the second. The
  second is the state of `0x2d2fa80`.
- The 1,836-byte form of `0x2d2fa80` and this one come from one source. The difference is where `L1Map::entry` is compiled. When the
  caller's unit sees its body, the compiler knows that the key does not escape and passes the user's address on. When it does not, as
  here, the key is copied to the stack first. In the node `entry` is `0x4dc5ad0`, in another region than these callers.

## Build devices, not claims about the node

- `L1Map::entry` holds its body itself. In the earlier packet it was a small wrapper that the callers took in.
- Eight codegen units for the crate, which puts `entry` and `Entry::or_default` into other units than the slice functions.
- 819 blank lines in `qtys/mod.rs`, so that the two overflow reports lie at 831:1 and 833:1 as in the node.
- `base::report`, the texts of the errors and the bodies of the record, event and removal functions are stand-ins.
- `jem.rs` is an allocator stand-in. Its size rule is adapted from [tikv-jemallocator](https://github.com/tikv/jemallocator) 0.6.0, MIT OR Apache-2.0
  ([license](../../../src/node115-risk-spot-keyed-refresh/vendor/tikv-jemallocator-0.6.0/LICENSE-MIT)).

## Owner

`orderbook`, by the owner decision in [RE-001-i11362-double-listed-owners](../RE-001-i11362-double-listed-owners/).

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log), rustc 1.95.0 for x86_64-unknown-linux-gnu, two builds with an empty CARGO_HOME that agree.
- Proof of change: [records.json](records.json) has every operand with its target. Before: no window. After: equal length and no
  difference outside relocation fields. Each of 3,408 one-bit changes outside the fields is rejected.
- Runtime logs: [offline.log](offline.log). Static comparison only. The node was not run.

```sh
python3 -B research/work-items/RE-006-node115-perp-twap-slice-reply/verify.py --rebuild --self-test
python3 -B research/work-items/RE-006-node115-perp-twap-slice-reply/verify.py --self-test
```

The second command needs no compiler.

## Limits

- `bodies.bin` holds compiler output. The lines marked `NOT PROVEN` in the log are callees whose bodies here differ from the node's:
  `entry`, `or_default`, the step, the failure text, the running record, the removal, the drops of the failure and of the event, the
  overflow report and the error formatter. They are the same operations at the same places, but this build does not prove them.
- The build has one drop of the failure. The node has two copies of it here, `0x44e0810` and `0x5a4a6f0`, both 842 bytes.
- Names and untouched fields are inferred. No gate changes.
