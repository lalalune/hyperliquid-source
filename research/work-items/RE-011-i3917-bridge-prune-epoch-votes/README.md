# RE-011 · #3917 · Epoch pruning of a vote tracker

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One new bridge FDE, `0x368a570..0x368accc`. Addresses are ELF VAs. Static
comparison only. No captured executable ran. No gate change.

## Observations

The function takes a tracker and an epoch. It splits the map at tracker +0x18
at the epoch (`0x3cecbf0`), stores the upper half back and walks the lower
half. For each entry it

- collects the hard voters of the selected value and drops the set, the same
  step that [`remove_entry`](../../../src/bridge/src/hard_quorum.rs) applies to
  an entry it removed. A first voter would end in `ud2`: the type has no values;
- releases the entry and appends its epoch to a list.

It returns the list. So all entries below the epoch leave, in ascending order,
and the entry of the epoch itself stays. The list gets its capacity from the
length of the lower half before the walk. A voter row of the second map has 72
bytes, so this is a signature tracker with the voted value `()`.

## Reconstruction

[probe.rs](probe.rs) is 1,790/1,884 bytes raw equal and 1,776/1,776 equal
outside its 27 relocation fields. It uses `VoteEntry` from
[src/bridge](../../../src/bridge/src/hard_quorum.rs). These build choices were
needed. They are inferences from code generation:

- The [map](map/src/lib.rs) lives in an upstream crate. Growing the list is
  then a call through the GOT, as in the target.
- The release of a B-tree stays a call, as in
  [batch 20](../RE-011-node115-bridge-identity-batch-20/).
- `btree::map`, `btree::navigate` and `btree::node` of `std` share a codegen
  unit. Otherwise the compiler does not know that the iterator step keeps no
  pointer to the iterator, and loads one buffer pointer again. Five units and
  the small companion functions of the probe give that grouping. With 8 to 16
  units, 13 of 430 instructions differ in registers and that load.

## Reproduce

From the repository root with Python 3.12 and Rust 1.95.0 on Linux x86-64:

```sh
p=research/work-items/RE-011-i3917-bridge-prune-epoch-votes
python3 -B "$p/verify.py"
cargo +1.95.0 test --release --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/prune-epoch-votes
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[verify.py](verify.py) makes two clean builds and requires equal output. It
checks the type, addend, symbol and destination of each field, the GOT slots
and the PLT stub of the unwind call. It rejects every single-byte flip, each
omitted or redirected field and a truncated body. [Three tests](probe.rs) cover
the layout, the order and the boundary in both map forms, and epochs before the
first and after the last entry. [Results](offline.log).

## Limits

- Destinations are read from the target and checked, not predicted. The
  window is relocation qualified.
- The callees have windows of their own. Only the calls to them are checked
  here. Their bodies in this build may differ from the node.
- The unit count describes this small build. It is not claimed as a node flag.
- All names are ours. The callers were not examined here.
- Unwind records and the exception table were not compared.
