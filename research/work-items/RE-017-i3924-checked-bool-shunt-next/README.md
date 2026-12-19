# RE-017 #3924 · GenericShunt::next of the checked boolean row collector

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only. Addresses are ELF VAs, ends exclusive.

## Result

One new window, 220 bytes: `[0x4fea5c0, 0x4fea69c)`, `core::iter::adapters::GenericShunt::next` over the owning
`L1Map<u64, bool>` iterator, mapped through a closure that rejects a key at or above a limit. Equal to the compiled
function on 208 of 208 bytes outside three 4-byte relocation fields (210 of 220 raw), LSDA equal (20 bytes at 0x388af0).
Not raw-equal: the build is not linked at node addresses.

## Source and build

This packet adds no new source. The source (`checked.rs`) and build (`build.sh`) are those of
[RE-001-node115-checked-bool-collect](../RE-001-node115-checked-bool-collect/), which registered only the collector
`0x5b9e440` and said that the next function received no window credit. That packet's `replay.run()` already
compares this function, checks its three destinations (dying_next 0x51db260, residual drop 0x5630000, `_Unwind_Resume`),
the LSDA, and rejects an inclusive-bound control build (`<=` changes `jae`/`jb` at +0x69 and +0x9e).
`register.py` calls that function, keeps the compiled 220-byte body in `bodies.bin` and registers the window.

## Attribution

`research/work-items/RE-001-node115-function-owners` gives `component:action-wire` (callers-first-party, both callers:
the collector 0x5b9e440 and its exact copy 0x5b9f8a0, whose caller 0x50faf90 is action-wire). The function is a
`core` iterator adapter instance with a first-party closure inlined, so it is tagged `dependency: rust-core`.

## Not established

- The key and error types, the meaning of the limit (the word at +0xb8 behind the iterator's pointer at +0x48) and
  the consumer of error tag 250. Types in `checked.rs` are layout stand-ins.
- The dying_next callee: the local one is 850 bytes against 834 in #115.
- `0x2707850` (220 bytes, caller 0x235adf0) has the same shape with other callees (dying_next 0x24441a0,
  error drop 0x29ec3c0). It is left for the differing-callee copy registration.

## Reproduce

```sh
python3 research/work-items/RE-017-i3924-checked-bool-shunt-next/register.py --record "$TMPDIR/cb"
python3 research/work-items/RE-017-i3924-checked-bool-shunt-next/register.py --check
python3 tools/run_tests.py --only tests/test_i3924_checked_bool_shunt_next_115.py
```

`offline.log` is the raw output of `--record`, `--register` and `--check` (cargo warnings filtered).
