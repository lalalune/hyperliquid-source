# RE-001 node #115: rows of user summaries (foundation-alt, Dec 24)

Component `foundation`. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses.
Static analysis and compilation only; nothing from the node is executed. No progress gate changes.

Question: in which form do the record writers at 0x50fc360, 0x50fd0e0 and 0x50fde50 receive the summaries they compute
in parallel?

## Result

| Start | Bytes | Raw equal | Function | Dependency |
|---|---:|---:|---|---|
| 0x4fea6a0 | 862 | 815 | `Flatten::next` over a `LinkedList` of vectors of `(address, summary)` | rust-core |

One complete `.eh_frame` function. All bytes outside the recorded relocation fields are equal, each field resolves to
the address bound to its symbol in [cases.json](cases.json), and the unwind program and exception table are identical.
It is standard-library code for types of the node and is registered as `rust-core`, not as first-party code.

## Observations

* The outer iterator takes 40-byte list nodes holding a vector, and `next` returns 136-byte pairs: a 20-byte address and
  a 112-byte summary. This is what rayon's `collect_vec_list` returns. The summaries are therefore not collected into
  one vector before they are compared with the last ones.
* The two iterators inside are dropped by 0x59ce240 and an unused row by 0x50eef30.
* The loop that calls `next` is generic over the iterator. With the concrete type in the loop, rustc inlines
  `Flatten::next` before code generation and what remains is a different function of 993 bytes.

## Limits

* The three writers themselves do not match yet and are not claimed.
* Names, the split of the summary's first 80 bytes and the other fields of `Item` are placeholders. Only sizes, the
  vector's position and what is dropped matter here.
* The two loops in the source only cause the instantiation; they are not node functions. Eight codegen units keep the
  drop functions separate.
* Called functions are bound by address and are not compared here. The allocator is a shim with the call shape of
  jemalloc; its symbols are never linked.

## Reproduce

From the repository root, rustc 1.95.0. `Cargo.lock` has no registry entry. `--rebuild` builds twice, each time with a
new empty `CARGO_HOME`, and requires equal functions.

```sh
p=research/work-items/RE-001-node115-alt-dec24-summary-rows
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/verify.py --self-test --rebuild
python3 -m unittest tests/test_foundation_alt_dec24_summary_rows_115.py
```

`offline.log` holds the output.
