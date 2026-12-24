# RE-011 · #3917 · Bridge2 deposit vote step

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One new bridge FDE, `0x44d6400..0x44d667c`. Addresses are ELF VAs. Static
comparison only. No captured executable ran. No gate change.

## Observations

The [vote analysis](../RE-011-node115-bridge-deposit-votes/) and the
[return image](../RE-011-node115-part-bridge-06-proof/) describe the rules:
amount word 0x154, event kind 0x39, pruned block 0x2f, then the finished map
at owner +0x160. A finished event needs a known report, else word 0x2e.
The compiler output adds these facts:

- The user pointer (action +0x48) and the event pointer (action +8) are both
  formed after the last gate, at `0x44d648d` and `0x44d6491`. The user copy
  reads through its own register.
- Both votes, `0x44d65d7` and `0x44d660b`, write to one stack slot, rsp +0xd8.
  The finished path then stores tag 6 at result +0x40 and drops the decision.
- The tree search `0x35be700` reads the node length at +0x482 and the edges at
  +0x488. With 64-byte keys this fixes the finished row value at 40 bytes:
  a flat user, amount and time. A nested report would take 48.

## Reconstruction

[probe.rs](probe.rs) is a generic step over an action trait. Taking both
borrows through accessors gives the separate user pointer. Reading
`action.user` directly folds it and does not match. One `vote` call followed
by a test of `finished` gives the two compiled calls. The map lookup sits in
its own module and is inlined from another codegen unit. The trait, names and
module split are inferences from code generation. The Rust source of the node
is unknown.

| FDE | Role | Raw equal | Equal outside RELA |
| --- | --- | ---: | ---: |
| 0x44d6400 | deposit vote step | 617/636 | 616/616 |
| 0x35be700 | finished map, tree search | 372/376 | 372/372 |
| 0x4556720 | finished map, ring search | 285/297 | 285/285 |
| 0x45450e0 | finished map, slice search | 406/414 | 406/406 |

Only the first row is new. The searches were registered by
[batch 25](../RE-011-node115-bridge-identity-batch-25/). They are compared
here because the step's own call fields name them, and get no new credit.

## Reproduce

From the repository root with Python 3.12 and Rust 1.95.0 on Linux x86-64:

```sh
p=research/work-items/RE-011-i3917-bridge-deposit-step
python3 -B "$p/verify.py"
cargo +1.95.0 test --release --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/deposit-step
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[verify.py](verify.py) makes two clean builds, requires equal output, follows
the actual call symbols and checks each destination. It rejects every
single-byte flip, each omitted or redirected field and a truncated body.
[Three tests](probe.rs) cover the native layout, the gate order and the
finished paths on both map forms. [Results](offline.log).

## Limits

- Destinations are read from the target and checked, not predicted. The 19
  unequal bytes are call displacements, so the window is relocation qualified.
- `-import-instr-limit=40` and the PIE model stand in for the import and
  linkage decisions of the full program. They are not claimed as node flags.
- `0x3f0e280` and `0x3f0e670` are external here. Their packets are the
  [report lookup](../RE-011-i3917-bridge-deposit-report/) and the
  [decision](../RE-011-i3917-bridge-deposit-decision/).
- Unwind records were not compared. The error type, voter, sets and members
  are opaque: only size, tags and alignment are constrained.
