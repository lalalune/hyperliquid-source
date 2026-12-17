# RE-012: Which library helpers of the startup height scan match node #115?

- Component: `foundation` library code reached from `node-runtime`, issue #3927
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation; relocation-qualified, not raw-equal
- Addresses are ELF VAs. Static analysis and compilation only; the captured
  binary is never executed and the probe is never run.

## Answer

Five functions compiled by the
[end-height-rebuild probe](../RE-012-node115-startup-end-height-rebuild/) equal
complete target FDEs outside their relocation fields. With copies that is 14
functions and 3,687 bytes. All are library generics, so they carry a `dependency`
and **no first-party credit**.

This packet registers 12 of them, 3,139 bytes. `0x15b58c0` and `0x15b59e0` were
registered first by
[RE-009-node115-checkpoint-listing](../RE-009-node115-checkpoint-listing/). The
bodies here agree with that packet and are not counted again.

| Body | Bytes | Addresses |
| --- | ---: | --- |
| `BTreeMap` `IntoIter::next_back` | 1,082 | `0x5152d00` |
| drop of `Vec<Result<u64, anyhow::Error>>` | 210 | `0x5958cb0`, `0x5b27790` |
| `BTreeSet::from_iter` | 274 | `0x15b54d0`, `0x15b57a0`, `0x15b58c0`, `0x15b59e0` |
| `anyhow::Error::construct` | 155 | `0x14cc300`, `0x14cc4f0`, `0x14cc790`, `0x16d49a0`, `0x4ece3f0` |
| `anyhow::Error::construct`, backtrace drop out of line | 157 | `0x2a022a0`, `0x2a02340` |

`0x5152d00` is the cursor that `0x595b520` steps at `0x595b726`.

## Operands

Every field is resolved in the target. Copies must use the same operands as the
first body, with three exceptions, each checked:

- the collector called by `from_iter` is a function start, used by one copy only;
- the error vtable has a function start in every slot, and is used by one copy only;
- the `LazyLock` drop is one registered under that name.

The two `unwrap` Locations in `next_back` have the compiler's line and column.

## Limits

Type arguments are those of the probe. Another type of the same layout gives the
same code, so the copies' element and error types are not identified.

## Reproduce

```sh
../RE-012-node115-startup-end-height-rebuild/build.sh OUT && python3 rebuild.py --objects OUT --check
```

Each of the 1,754 compared code bytes is changed in turn and rejected.
