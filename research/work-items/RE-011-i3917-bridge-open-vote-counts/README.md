# RE-011 · #3917 · Open votes of one voter

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Three new FDEs of 889 bytes. Addresses are ELF VAs. Static comparison only. No
captured executable ran. No gate change.

| Counter | Caller | Key, voter, vote | Component |
|---|---|---|---|
| `0x4352850..0x4352bc9` | `0x368c01e` in `0x368b9d0` | `u64`, 32 bytes, none | `bridge` |
| `0x4353290..0x4353609` | `0x368e91f` in `0x368e2e0` | `u64`, 32 bytes, 72 bytes | `bridge` |
| `0x4353610..0x4353989` | `0x368ff9f` in `0x368fa30` | 20 bytes, 20 bytes, 12 bytes | `l1-shared` |

## Observations

Each counter walks all entries of a signature tracker. For an entry that is
still open it counts the values that the voter has voted for. A decided entry
adds nothing. Its votes are still walked but not searched. The sum
stays at the maximum when it overflows. The callers refuse a new vote when the
count exceeds 2,199. The voted value has no bytes in these three trackers.

The first two counters have the same bytes outside their relocation fields. The
third differs from them in three bytes, which hold the row size and the offset
of the value for a 20-byte key.
[An earlier packet](../RE-008-staking-pending-count-4353610/) found this and
left all three unmatched. Its record stands as the state at that time.

## Reconstruction

One generic function in [probe.rs](probe.rs) gives all three. These choices
were needed. They are inferences from code generation:

- The [map](map/src/lib.rs) lives in an upstream crate. Neither `next` nor
  `size_hint` of its iterator is marked `#[inline]`. With the attribute on
  `size_hint` the counters are 880 bytes and keep a comparison that the target
  does not have. With it on both methods they are 970 bytes.
- The import limit of ThinLTO is 60. Limits from 45 to 60 were tried and give
  the same bodies. With the default of 100 the tree iterator step is inlined.

In a larger test build the same generic also gave the registered counters
`0x4351f60` and `0x43523d0` for trackers with a real value. `0x4352bd0`, with a
second voter kind, matched there only with `#[inline]` on `size_hint`. So the attribute
may stand for some other difference in the node's build.

## Reproduce

From the repository root with Python 3.12 and Rust 1.95.0 on Linux x86-64:

```sh
p=research/work-items/RE-011-i3917-bridge-open-vote-counts
python3 -B "$p/verify.py"
cargo +1.95.0 test --release --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/open-vote-counts
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[verify.py](verify.py) makes two clean builds and requires equal output. It
checks the type, addend, symbol and destination of each field, the GOT slots and
both library panic locations. It tells the counters apart by their entry point
in the probe and checks the calling instruction in the target. It rejects every
single-byte flip, each omitted or redirected field and a truncated body.
[Four tests](probe.rs) cover the layout, open and decided entries in all map
forms, the other two instances and the sum at its maximum.
[Results](offline.log).

## Limits

- Destinations are read from the target and checked, not predicted. The
  windows are relocation qualified.
- The import limit describes this small build. It is not claimed as a node flag.
- The callees have windows of their own. Only the calls to them are checked
  here.
- All names are ours. The functions have no exception table. Their unwind
  records were not compared.
