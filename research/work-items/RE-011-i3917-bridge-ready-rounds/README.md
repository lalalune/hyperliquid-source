# RE-011 · #3917 · Search for vote rounds that became ready

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One new bridge FDE, `0x36879a0..0x368851f`. Addresses are ELF VAs. Static
comparison only. No captured executable ran. No gate change.

## Result

All 2,815 bytes outside the 32 relocation fields are equal, and 2,832 of 2,943
are equal raw. The 128-byte exception table is equal.

## Observations

The steps are those of [`0x3688520`](../RE-011-i3917-bridge-ready-votes/), on a
tracker with 64-byte keys and 32-byte values. For each open round the function
takes the first value that has both quorums, closes the round with it and
returns the key, copies of both voter maps and the value. What it computes was
established by [emulation](../RE-009-i3923-vote-round-quorum-scan-115/) before.

Two things differ from the sibling. The first voters have 32-byte keys, and the
first quorum is the stake check `0x36c7f70`. It is called directly with the
stake table, the word at stake table +0x58 and the voters.

Its three callers pass `Bridge2`+0x18 as the tracker, so it is registered as
`bridge`. The [l1-shared review](../RE-001-i3914-l1-shared-residual-ownership/)
lists it, like the sibling, by position in the code only.

## Reconstruction

[probe.rs](probe.rs) uses the generic source of the sibling. These choices are
inferences from code generation:

- The entries are walked through a helper that is not marked inline, as the
  votes already were. Without it two registers are swapped in the set-up.
- `release` is a second user of the drop glue of `(map, map, value)`. With it
  that glue stays a call on the unwind path, as in the target. Without it the
  frame layout and most registers differ.
- `each_address`, the upstream crate and the ThinLTO import limit of 60 are as in
  the sibling. The limit describes this small build. It is not claimed as a node flag.

## Reproduce

From the repository root with Python 3.12 and Rust 1.95.0 on Linux x86-64:

```sh
p=research/work-items/RE-011-i3917-bridge-ready-rounds
python3 -B "$p/verify.py"
cargo +1.95.0 test --release --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/ready-rounds
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[verify.py](verify.py) makes two clean builds and requires equal output. It
checks the type, addend, symbol and destination of each field, the GOT slots,
the imports, the PLT stub of the unwind call, both panic locations, the two float
constants and the exception table. It rejects every single-byte flip, each
omitted or redirected field and a truncated body. [Four tests](probe.rs) cover
the layout, the choice of value, both strict limits, a zero share and closed
rounds, in both map forms. [Results](offline.log).

## Limits

- Destinations are read from the target and checked, not predicted. The
  window is relocation qualified.
- `stake_quorum` is a stand-in. Only the call to it is compared. The other
  callees have windows of their own and get no new credit.
- All names are ours. The parts of the 64-byte key are not known.
