# RE-009 #3910 · 0x23702c0, the directory of a home with one shard

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. Addresses are ELF virtual addresses.

Question: is 0x23702c0 (273 B), which has no comparison window, a storage function, and what is its source?

## Result

It is `Vec::from_iter` over an optional shard. For a shard it formats `{dir}/{shard}`, registers the path with
`OwnedDbDir::new` and stores the pair; without one the vector is empty.

| Operand | #115 | Compiled here |
|---|---|---|
| +0x63 | 0x294a910 (20 B) | `Display` of `String` |
| +0x79 | 0x1696db0 through the GOT | `Display` of `RocksDbShard` |
| +0x85 | 0x43aa84 | the pieces of `{}/{}` |
| +0xa1 | 0x16961b0 through the GOT | `OwnedDbDir::new` |

The code is equal and so are all 10 references. [records.json](records.json) has the comparison.

Who uses it: only 0x23b0180, `BTreeMap::from_iter`, which only 0x2bacad0 calls. 0x2bacad0 has the code of 0x57c42d0,
the constructor of a home with its registered directories. So it is library code (`rust-alloc`) instantiated for storage,
like 0x5b722c0 (288 B), the same step of 0x57c42d0. The window is not registered here.

Lane i11362 found the function while listing the functions of #115 without a window.

## Limits

- The iterator (`Option` here) and the split into two functions are properties of this harness. The generic
  constructor of the [checkpoint group](../RE-009-i3910-storage-checkpoint-group/README.md) gives the 288-byte form of
  0x5b722c0 in every crate tried, not this one. Why #115 has both forms is open.
- In that harness `Owned::new` formats the directory as `&str`. With `format!("{dir}/{shard}")` on the `String` all
  references of 0x5b722c0, 0x5162610 and 0x57c42d0 are equal. The harness is not changed here.

## Reproduce

```sh
python3 -B research/work-items/RE-009-i3910-storage-shard-dirs/verify.py             # records only
python3 -B research/work-items/RE-009-i3910-storage-shard-dirs/verify.py --rebuild   # rustc 1.95.0, offline, empty CARGO_HOME
```

`--rebuild` also builds the feature `neg_reference`, which formats a `&String`: the code stays the same and +0x63 names
another function, so only the reference shows it. [offline.log](offline.log) has the run.
