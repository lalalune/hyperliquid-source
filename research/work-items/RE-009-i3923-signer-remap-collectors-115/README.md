# Signers of a quorum by address: the vector collectors 0x2357040 and 0x5b7a830 of ABCI

- Component: abci; dependencies: none. Issue: #3923.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Claim status: observation for bytes, unwind data and destinations; type and field names are a model.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

Question: the retain steps over pending state heights ([seven copies](../RE-009-node115-abci-pending-steps/),
[the eighth](../RE-009-i3923-pending-ring-copy-115/)) hand the signers of a quorum to 0x2357040 or 0x5b7a830. Both packets left
these collectors open. An [earlier model](../RE-009-node115-abci-ready-remap/) of 0x2357040 had 2,409 bytes. What exactly do
they compute, and which source gives their code?

## Result

Both complete functions equal functions that rustc 1.95.0 emits from one source in `harness/`, outside the relocation fields.
Unwind programs and exception tables are equal.

| Node function | Bytes | Equal without masking | Fields | Build |
| --- | ---: | ---: | ---: | --- |
| 0x2357040..0x2357a05 | 2,501 | 2,417 | 23 | `first` |
| 0x5b7a830..0x5b7b0d5 | 2,213 | 2,137 | 22 | `second` |

The source is one line over a consuming iterator of the signers map (`by_address` in [main.rs](harness/src/main.rs)):

```rust
rows.filter_map(|row| registry.address(row.0, *epoch).map(|address| (address, row.1))).collect()
```

* Rows come in map order, from a ring (tag 2) or a tree. A row is a 32-byte signing key and a 72-byte value.
* 0x36ca940 looks up the key at the epoch behind the second captured reference. It is read again for every row.
* A key without an address is left out and its error is dropped. Nothing reports it. The value of a known key is moved
  unchanged behind its 20-byte address.
* The result keeps the input order and may name an address twice. The map builder that follows (0x2dafd30 or 0x4dc0330)
  sorts and removes duplicates.
* No row found: the empty vector, without an allocation. Otherwise the capacity starts at 4 rows of 96 bytes.

So the two addresses are not two behaviours. They are the same source in two codegen units.

The error of the registry has 112 bytes. With 120 bytes, the size in the earlier model, both lengths stay the same but the
stack offsets differ from the node.

## Operands

`cases.json` binds each symbol to one node address, `records.json` lists every field. The iterator's destructor (0x23080b0,
0x5b1ab80), `panic_in_cleanup` and the allocation error handler are also equal to what this harness compiles. The other callees
are bound by their place in the function only: the registry lookup, the error's destructor (0x277e390, 0x5b1b250), the tree
iterator's `dying_next` (0x24444f0, 0x51dfbc0), vector growth (0x231e050, 0x5963a10) and jemalloc.

## Build devices

The source does not decide the difference between the two functions; the grouping of modules into codegen units does. The
functions named `unrelated` have no meaning. Their amounts, set by the feature `second_set`, make rustc's three units come out as
follows. This was found by a search over unit counts and amounts.

* Both: `Rows::next` is in another unit than the collector. ThinLTO imports it only after `FilterMap::next` was inlined at both
  places, so the first loop tests the map's kind for every row while the second loop is split into a ring loop and a general one.
  In one unit the collector has 753 bytes and calls `FilterMap::next`.
* 0x2357040: the closure is in another unit than the collector, and `Error` is dropped in the registry's own method.
* 0x5b7a830: the closure is in the same unit, and a caller in another unit keeps the C calling convention (`rax` returns the
  result pointer).

They do not show how the node's crates are divided. The allocator crate only names jemalloc's functions.

## Controls

* `verify.py --controls`: 12 corrupted inputs (opcode, relocation field, exchanged symbols, exception table, unwind program,
  length) are rejected.
* `source_controls.py` builds seven changed harnesses. Not equal to either function: the next epoch, a zero address for an
  unknown key, an error of 120 bytes, another tag for `Ok`, one codegen unit. Dropping the error in the closure gives 2,485
  bytes and only 0x5b7a830 still matches. Taking the row apart in the closure pattern changes nothing, so the packet does not
  decide that spelling.

## Limits

* One compiled body can fit several element types. The meaning of the 72-byte value is not shown.
* The lookup itself is compared elsewhere (0x36ca940, staking); here it is an opaque call.

## Reproduce

```sh
P=research/work-items/RE-009-i3923-signer-remap-collectors-115
python3 -B $P/verify.py --rebuild --controls
python3 -B $P/source_controls.py
python3 tools/run_tests.py --only tests/test_i3923_signer_remap_collectors_115.py
```

`verify.py` is the comparison program of RE-009-node115-abci-pending-steps, unchanged. The harness has no external crates.
[offline.log](offline.log) is the output of the first two commands.
