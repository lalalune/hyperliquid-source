# RE-011 · #3917 · Search for votes that became ready

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One new bridge FDE, `0x3688520..0x3688f8c`. Addresses are ELF VAs. Static
comparison only. No captured executable ran. No gate change.

## Observations

The function takes a vote tracker, a first quorum and a set of 20-byte
addresses. It walks the entries of the map at tracker +0x18 and skips each
entry that is already decided. For the others it walks the voted values. For
each value it

- collects the first voters into a set and asks the first quorum
  (`0x430a340`, through a GOT slot);
- if that holds, collects the second voters and checks their share. The rule at
  tracker +0x38 is a float. Zero accepts every set. Otherwise the number of
  voters found in the address set must exceed the rule times the size of
  that set;
- if both hold, marks the entry decided, copies both voter maps into the
  result and goes on with the next entry.

So a call can close entries without a new vote, for example after the address
set changed. The key and the voted value of this tracker have no bytes, so it
holds at most one entry. `0x36879a0` has the same steps for a tracker with
64-byte keys and 32-byte values. It is not matched here.

## Reconstruction

[probe.rs](probe.rs) is 2,560/2,668 bytes raw equal and 2,544/2,544 equal
outside its 31 relocation fields. These choices were needed. They are
inferences from code generation:

- The [map](map/src/lib.rs) lives in an upstream crate. Growing the result is
  then a call through the GOT, as in the target.
- The import limit of ThinLTO is 60, as in the
  [validator set step](../RE-011-i3917-bridge-validator-set-sign/). With the
  default of 100 the tree iterator step is inlined.
- A second user of the address set iterator keeps its step out of line.
- A closed entry is recognised through a copy of the decided value, and the
  row is a key with a nested triple.
- The first map passes through a block and the second through an `Option`
  before they enter the row. This only adds the stack copies of the target. The
  original expression is unknown.

## Reproduce

From the repository root with Python 3.12 and Rust 1.95.0 on Linux x86-64:

```sh
p=research/work-items/RE-011-i3917-bridge-ready-votes
python3 -B "$p/verify.py"
cargo +1.95.0 test --release --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/ready-votes
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[verify.py](verify.py) makes two clean builds and requires equal output. It
checks the type, addend, symbol and destination of each field, the GOT slots,
the `memcmp` import, the PLT stub of the unwind call, both panic locations and
the two float constants. It rejects every single-byte flip, each omitted or
redirected field and a truncated body. [Four tests](probe.rs) cover the layout,
both quorums, the strict share limit, a zero rule and decided entries, in both
map forms. [Results](offline.log).

## Limits

- Destinations are read from the target and checked, not predicted. The
  window is relocation qualified.
- The first quorum `0x430a340` has no window yet. The tests use a stand-in.
  The other callees have windows of their own, and only the calls to them are
  checked here.
- The import limit describes this small build. It is not claimed as a node flag.
- All names are ours. The callers were not examined here.
- Unwind records and the exception table were not compared.
