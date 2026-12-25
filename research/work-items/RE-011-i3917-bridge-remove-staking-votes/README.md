# RE-011 · #3917 · Staking vote removal, third instance of `remove_entry`

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One new bridge FDE, `0x3689390..0x36898ab`. Addresses are ELF VAs. Static
comparison only. No captured executable ran. No gate change.

## Result

`0x3689390` is
[`bridge::hard_quorum::remove_entry`](../../../src/bridge/src/hard_quorum.rs)
with three other type arguments. [Batch 20](../RE-011-node115-bridge-identity-batch-20/)
recovered that function from its instances `0x3689fd0` and `0x36898b0`. No new
logic was needed. The types follow from the target:

- the key has 20 bytes: `0x3ce5ff0`, which takes the entry out of the map at
  tracker +0x18, compares `0x14` bytes;
- the voted value is `()`: the row of the inner map is 64 bytes and holds
  nothing but the two voter maps, at +0 and +0x20;
- a voter row of the second map has 12 bytes and no values can exist. A first
  row ends in `ud2`, as for `NoVoter` in the other two instances.

So the entry is removed, and the result is an empty set for a decided entry
with votes and nothing otherwise. The set is collected a second time and
dropped. The [vote expiry](../RE-008-node115-staking-jailing/vote-expiry/) in
staking calls this at `0x3c361a5` and drops the result. That fits 12-byte vote
times, but the meaning of the 12 bytes is not established here.

[probe.rs](probe.rs) is 1,257/1,307 bytes raw equal and 1,247/1,247 equal
outside its 15 relocation fields. It uses a plain `BTreeMap` and the default
import limit of the compiler. A limit of 60 does not match.

## Reproduce

From the repository root with Python 3.12 and Rust 1.95.0 on Linux x86-64:

```sh
p=research/work-items/RE-011-i3917-bridge-remove-staking-votes
python3 -B "$p/verify.py"
cargo +1.95.0 test --release --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/remove-staking-votes
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[verify.py](verify.py) makes two clean builds and requires equal output. It
checks the type, addend, symbol and destination of each field, the GOT slots
and the PLT stub of the unwind call. It rejects every single-byte flip, each
omitted or redirected field and a truncated body. [Three tests](probe.rs) cover
the layout, both map forms, open entries, missing votes and missing keys.
[Results](offline.log).

## Limits

- Destinations are read from the target and checked, not predicted. The
  window is relocation qualified.
- The callees have windows of their own. Only the calls to them are checked
  here. Their bodies in this build may differ from the node.
- The caller passes a count and a source location that this body does not read.
- The function lies in the bridge inventory but serves staking. This packet
  does not decide who owns it.
- Unwind records and the exception table were not compared.
