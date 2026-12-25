# RE-009 #3910: unwind records of 24 further storage windows

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- Component: storage. Toolchain: rustc 1.95.0, ThinLTO, overflow checks. Nothing built is run.
- Claim: observation. No code window is registered and no gate changes.

## Question

[Wave 3](../RE-009-i3910-storage-dec24-unwind-wave3/README.md) left 24 windows with a dependency tag without an `equal`
unwind verdict. Do builds of their packets' sources give the records of #115?

## Result

For 23 of them, yes ([records.json](records.json), [results.tsv](results.tsv)). The 24th, `0x2a978d0`, needed no build:
[RE-009-node115-i3910-point-unwind](../RE-009-node115-i3910-point-unwind/README.md) already compares its FDE (120 B) and
LSDA (92 B) byte for byte; wave 3 missed that because the packet has no `results.tsv`. One first-party window registered
after wave 3, `0x1696780`, is added here.

| Harness | Windows | Source packet |
| --- | --- | --- |
| `owned-dir` | `0x1696780` | agy-storage-owned-dir-drop |
| `snapshot-fold` | `0x2702d20` | RE-005 storage-snapshot-fold |
| `slot-release`, `slot-vector` | `0x3d56240`, `0x3da4c20` | i3910-slot-release, -slot-vector-release |
| `route-writer` | `0x3d09a90` | RE-001 rust-core-p06 |
| `snapshot` | `0x23378b0 0x582c300` | i3910-upper-root-drops, -upper-writer |
| `listing` | `0x15b58c0 0x15b59e0 0x15b5b00 0x1541040 0x150d100` | checkpoint-listing, restore-directory-copy |
| `rocks` | `0x1691e20 0x16957a0 0x169b590 0x3d5ed10 0x5c3f000 0x37befd0` | rocksdb-checkpoint-properties, open-family-cleanup, checkpoint-savep, native-hub-fold |
| `write` | `0x58287c0` | i3910-archive-forward |
| `projection` | `0x231bc30` | i3910-archive-projection |
| `tree` | `0x35bfa90` | i3910-slot-tree |
| `join` | `0x2e4b3d0` | i3912-block-read-join-poll |
| `point` | `0x2b16f30` | i3910-point-output |
| `adhoc` | `0x1696120` | [adhoc.rs](harness/adhoc.rs) |

## What had to change

- **Padding.** LLVM pads the last FDE of an object to eight bytes. Where only that differed, one more function is kept in
  the object that holds the window. It changes the size of the other records, not the code of the window. For `0x169b590`
  and `0x1691e20` the window must also be the last function; functions are ordered by symbol hash, so their crate gets a
  fixed `-Cmetadata`, found by search. This says nothing about the metadata or the neighbours in the original build.
- **Set collectors.** In #115 the direct call to the insertion sort has a landing pad, so its caller did not know that the
  sort cannot unwind. With `-import-instr-limit=50` the sort is not imported and the records are equal. That setting is
  one way to get there; the original reason is not known.
- **Checkout path.** Cargo hashes the absolute path of a crate outside the workspace root into its symbols. A first
  version gave equal records in one checkout and other padding for `0x1691e20` and `0x16957a0` in a second one. Each root
  now reaches the repository through a link inside it, so Cargo sees relative paths.
- **ruint.** `0x35bfa90` tests equality before the borrow (`0x35bfb54..0x35bfb5f`). The vendored ruint 1.21.1 tests the
  borrow first and gives 355 bytes instead of 389. `verify.py` swaps the two branches in a scratch copy, which gives the
  function and the record. The source packet matched it with ruint 1.20.0. So #115 does not have the 1.21.1 order.

The roots in `harness/` name only crates of this repository. jemalloc is declared, not compiled, and `rocksdb` uses the
bindings-only `rocks-sys` of RE-009-node115-archive-index-clone.

## Open

- Relocation placement, callees and data are separate questions, and the identity gate stays false.
- The dependency tags and names are those of the source packets; several types are layout stand-ins.

## Reproduce

    p=research/work-items/RE-009-i3910-storage-dec24-unwind-wave4
    python3 -B $p/verify.py --self-test             (seconds, no compiler)
    python3 -B $p/verify.py --rebuild --self-test   (every harness built twice; needs libclang)
    python3 -m unittest tests/test_storage_i3910_dec24_unwind_wave4_115.py

`offline.log` is the output of the second command.
