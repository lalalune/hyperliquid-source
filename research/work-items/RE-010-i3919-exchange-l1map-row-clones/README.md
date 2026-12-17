# RE-010 node 115: copies of deques whose rows hold L1Maps

Issue #3919. Node 115 only, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

**Result.** 11 probe crates emit 40 functions that equal 75 complete .eh_frame FDEs
(54,490 bytes) with no registered window at discovery. Every byte outside a relocation field, every exception
table and every referenced constant is equal. The bodies are relocation-qualified: the 983 operand fields are
resolved in the node, not placed or linked. The code is generic library code (core and alloc), so all windows carry
a dependency tag and none counts as first-party exchange code.

| Family | Windows | Bytes | Role |
| --- | ---: | ---: | --- |
| clone | 28 | 27,556 | VecDeque::clone of the rows (rust-alloc), and the seven 398-byte clones of a pair of maps (see Unknowns) |
| call_mut | 24 | 11,999 | the closure that copies one row (rust-core) |
| try_fold | 19 | 14,079 | the slice walk inside VecDeque::clone, one per row type (rust-core) |
| drop_in_place | 3 | 453 | the guard VecDeque::drop uses for the second half (rust-core) |
| clone_subtree | 1 | 403 | BTreeMap clone_subtree of a map without values (rust-alloc) |

## What the rows look like

An L1Map is an enum of a ring of pairs and a BTreeMap, with the tag in the ring capacity. The derived clone copies fields in
declaration order, so the order of the loads gives the field order. types.rs lists each row type next to the function
that walks it. For example 0x50f2790 walks rows of an address and (String, u64, map, u64, u64), and 0x50f71d0 walks rows
of a u64 and two maps followed by a set.

## Why 12 crates

rustc puts each library module in its own codegen unit and then merges the smallest ones. Whether the walk stays a separate function depends
on that merge:

- Walks at 0x50f...., with parents at 0x582c5d0 to 0x5856880, come from three units. pad() in those crates instantiates
  unrelated BTreeMap and VecDeque code to steer which modules merge. It is a tool to reach the partition, not recovered code.
- Most closures come from eight units and P2::clone from five.
- The same probes also equal 0x24eab70, 0x24f44e0, 0x457fdc0, 0x45895d0 (eight units), 0x4586fe0 (four units) and
  0x391ca70. Other packets registered those first, so they are not recorded here.

## Unknowns

- Types are layout stand-ins. Names are ours, and several row types can share one body. A match fixes sizes, offsets and
  copy order, not the type name.
- Inside a body one symbol always reaches one address. The packet does not check that each callee equals the function the probe
  calls, so equal copies (for example the seven of P2::clone) are not told apart by their callees.
- The pair of maps is P2 in types.rs. A tuple and a derived struct give the same code, so its crate is unknown. The seven
  windows are tagged rust-core and not credited to a first-party component.
- Act in types.rs is a stand-in for a 0xf0-byte key, not the recovered action.
- Not matched: 0x50f2fd0, 0x50f3e40, 0x50f4170, 0x50f42e0, 0x50f4580, 0x50f6480, 0x50f8760 and 0x50f8a80. For 0x50f3e40 the
  second map has a key without values; the best probe was 720 bytes against 812. For 0x50f42e0 (an optional action as key)
  it was 609 against 661. For 0x50f8760 the probe inlines a Vec clone that the node calls (874 against 792).
- Functions shorter than 150 bytes are not searched.

This packet closes no gate.

## Reproduction

    python3 -B research/work-items/RE-010-i3919-exchange-l1map-row-clones/rebuild.py --build BUILD_DIR
    python3 -B research/work-items/RE-010-i3919-exchange-l1map-row-clones/rebuild.py
    python3 -B -m unittest tests.test_exchange_i3919_l1map_row_clones_115

The first command compiles the crates with Rust 1.95.0, offline from vendored sources, and fails if a stored body
changes. --build DIR --write --discover repeats the search over FDEs that other packets do not register. Nothing is
executed. offline.log has the output of these commands.
