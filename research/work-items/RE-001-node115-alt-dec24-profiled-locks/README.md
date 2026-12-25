# RE-001 node #115: three closures under the profiled locks (foundation-alt, Dec 24)

Components `foundation` and `consensus`. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses.
Static analysis and compilation only; nothing from the node is executed. No progress gate changes.

Question: which source gives the uncovered neighbours of the lock closures matched by
[RE-012-node115-profiled-reads-01](../RE-012-node115-profiled-reads-01/README.md) and
[RE-012-node115-foundation-profiled-word-4fbc7e0](../RE-012-node115-foundation-profiled-word-4fbc7e0/README.md)?

## Result

| Start | Bytes | Raw equal | Lock | Work under the lock | Component |
|---|---:|---:|---|---|---|
| 0x4fbba00 | 949 | 847 | mutex | shared payload looked up by 32-byte key, reference count raised | consensus |
| 0x4fbbf50 | 1,121 | 1,007 | mutex | 0x178-byte record looked up by 32-byte key and cloned | foundation |
| 0x4fbd920 | 1,279 | 1,120 | reader-writer, read | whether a 0x28-byte optional state is present | foundation |

Three complete `.eh_frame` functions, 3,349 bytes. All bytes outside the recorded relocation fields are equal, each
field resolves to the address bound to its symbol in [cases.json](cases.json), and unwind programs and exception
tables are identical.

## Observations

* Both lookups read a store with a ring of keys at +0x00, an `L1Map` at +0x20 and 0x78 bytes in all. This is the store of
  [RE-001-node115-alt-dec24-bounded-map](../RE-001-node115-alt-dec24-bounded-map/README.md). The mutex byte is at +0x00,
  the data at +0x08 and the sampling flag 0x2a0 bytes after the data.
* `L1Map::get` finds the key and value pair in both arms of one `match` and drops the key afterwards. Written per arm
  the lookups are 943 and 1,122 bytes with another block order.
* The copied words of the record are declared before the part with its own clone: they are read before 0x4fb4830 is
  called, although they sit behind it in memory.
* 0x4fbd920 needs the overlap helper of the read lock without a forced inline. The presence test then sinks below the
  second clock reading as in the target; with the forced inline the body has 1,317 bytes. The matched 0x4fbd410 is kept
  in the harness as a control and is equal either way.
* 0x4fbbf50 does not return the result address in RAX, so its caller is in the same codegen unit.
* The harness also gives 0x4fbc5a0, which RE-012-i3927-node-runtime-profiled-mutex-wave1 registered first. It stays in
  the source as a control and is not registered here.

## Limits

* State, key and payload names are stand-ins that fix size, offsets, niche and ownership. Callee bodies are placeholders.
* The cleanup of 0x4fbbf50 calls 0x4f30cd0 for the timed result and 0x4f2d880 for the plain one. The harness folds both
  into one glue function, so that symbol is bound to the pair of addresses, not to one.
* The components follow RE-001-node115-function-owners, where all three are leads and not proofs.
* Still open next to these: 0x4ef8e20, a callee of 0x4fbc3c0 (removal of an `H256` key from an `FxHashMap`). The harness
  gives 0x4ef8e20 at 414 of 414 bytes with the two operands of the first multiplication exchanged. A probe gave the
  target's order only when the key's `hash` method went through one more devirtualized call before inlining.

## Reproduce

From the repository root, rustc 1.95.0. `harness/Cargo.lock` has no registry entry. `--rebuild` compiles twice, each time
with a new empty `CARGO_HOME`, and requires equal functions.

```sh
p=research/work-items/RE-001-node115-alt-dec24-profiled-locks
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/verify.py --self-test --rebuild
python3 -m unittest tests/test_foundation_alt_dec24_profiled_locks_115.py
```

`offline.log` holds the output.
