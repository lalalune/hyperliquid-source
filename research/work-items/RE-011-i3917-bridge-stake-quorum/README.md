# RE-011 · #3917 · Stake test of a vote

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One new FDE, `0x430a340..0x430a5d7`, registered under `l1-shared`. Addresses are
ELF VAs. Static comparison only. No captured executable ran. No gate change.

## Observations

The function has two callers: the bridge search for
[ready votes](../RE-011-i3917-bridge-ready-votes/) (`0x3688520`, through the GOT)
and the `l1-shared` quorum `0x3686fc0`. It takes a map from address to weight,
a part at +0x20 and a set of voters. The voters with a weight are added up by
`0x4351890`, all weights by a loop of its own. If a sum leaves `u64`, the vote is
refused. Otherwise the voters must have more than the part of the whole. The
[vote quorum packet](../RE-010-node115-vote-quorum-weight/) found this by
interpreting the body. New here is the match.

## Reconstruction

[probe.rs](probe.rs) is 648/663 bytes raw equal and 647/647 equal outside its
four relocation fields. These choices were needed. They are inferences from code
generation:

- The comparison is a function of its own, inlined. It moves the rows into a
  variable before the first sum and passes them on by reference.
- The rows are added up in a loop, the voters with `try_fold`.
- The import limit of ThinLTO is 45. With 25 or 35 and with 60 or 100 other
  functions are inlined.
- A second user of the tree iterator keeps its step (`0x37c4430`) out of line.

## Reproduce

From the repository root with Python 3.12 and Rust 1.95.0 on Linux x86-64:

```sh
p=research/work-items/RE-011-i3917-bridge-stake-quorum
python3 -B "$p/verify.py"
cargo +1.95.0 test --release --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/stake-quorum
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[verify.py](verify.py) makes two clean builds and requires equal output. It
checks the type, addend, symbol and destination of each field and both float
constants. It rejects every single-byte flip, each omitted or redirected field
and a truncated body. [Tests](probe.rs) run all 136 interpreted cases of the vote
quorum packet. [Results](offline.log).

## Limits

- Destinations are read from the target and checked, not predicted.
- The import limit describes this small build. It is not claimed as a node flag.
- All names are ours. Unwind records were not compared.
