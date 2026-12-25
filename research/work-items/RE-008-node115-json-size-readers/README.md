# RE-008 #3928 · JSON readers of the order size

Target: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: the harness size reader was 21 bytes shorter than 0x4216900 and 0x4217050. What makes them equal? Static comparison of compiler output only. Nothing captured or compiled was run.

## Result

**2 functions, 3,458 bytes are equal to #115 outside relocation fields.**

| start | bytes | harness function |
| --- | ---: | --- |
| 0x4216900, 0x4217050 | 1,729 each | quantity over `u64`: `Deserialize` from a string |

[build.sh](build.sh) stages the harness of [the order-core packet](../RE-008-node115-json-order-core/) without its import limit; [patch.py](patch.py) then makes
one change.

**The error cleanups stay addressed.** The node stores the finished value and the error of the closing bracket on the stack and
hands the error's address to the 103-byte cleanup at 0x42327b0. In the harness LLVM had made that cleanup take the error itself,
so the stack copy was gone. Its address is now used once next to the readers, which keeps the pointer argument.
[The signed size reader](../RE-001-node115-foundation-map-price/SIZE.md) at 0x4217720, which calls the same cleanup, needed the same device.

## Observed, inferred, unknown

* Observed: equal length and equal bytes outside the recorded four-byte relocation fields. Every direct call lands on an unwind-table
start; strings, constants and the kind of relocated data agree (counts in [census.json](census.json)); one flipped byte per body is
rejected. A second build in another directory gave the same bodies.
* Observed: the expectation tables of the two size readers, 0x6482f58 and 0x6482df8, lead to one formatter at 0x4229370 whose text is
"u64 for SzPriv". The two are therefore the sizes of two markets. The harness name printed for them is another quantity with
the same body, `Wei`.
* Inferred: the node keeps the cleanup's pointer argument for some reason of its own, such as a user in another codegen unit. The
address in the harness is a device, not a claim about node source.
* Not checked: LSDA contents, vtable entries. Relocation values were not produced by a link. No gate changes.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12, pyelftools, GNU binutils, from the repository root.

```sh
p=research/work-items/RE-008-node115-json-size-readers
d=$(mktemp -d); bash $p/build.sh $d/b
python3 -B $p/census.py --verify --rebuild $d/b/second,$d/b/plain
python3 -B -m unittest tests/test_node115_json_size_readers.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

`census.py --write DIRS` regenerates census.json and bodies.bin, `--register` the window shard, followed by `make catalogue`.
