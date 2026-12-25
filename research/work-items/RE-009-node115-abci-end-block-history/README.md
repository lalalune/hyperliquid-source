RE-009 issue 3923: end-of-block history record 0x5a03fa0 / 0x5a046f0
======================================================================

Target: Linux x86-64 hl-node #115, a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Addresses are
ELF VAs. The binary is read as data and never run.

Result
------

Both history records match #115 outside their relocation fields. The build uses one non-default LLVM option as a build
device (see Build device below), so these are compiled matches under a stated flag, not a proof of the node flags.

| #115 FDE | Bytes | Raw equal | Relocation bytes | Differ outside relocations | Calls bound |
| --- | ---: | ---: | ---: | ---: | --- |
| [0x5a03fa0, 0x5a046ec) raw-root history (ctx+0x400) | 1,868 | 1,650 | 220 | 0 | 7 symbols, each to one address |
| [0x5a046f0, 0x5a04e3c) linked-root history (ctx+0x3e0) | 1,868 | 1,650 | 220 | 0 | 7 symbols, each to one address |

Two new abci windows, 3,736 B (research/byte-windows/abci-end-block-history.json). Owner abci: the only callers are the
registered end-of-block root selectors 0x5a07ec0 / 0x5a08720 (RE-009-node115-abci-end-root).

Source shape
------------

[probe/hist.rs](probe/hist.rs), on the repository L1Map model (src/node115-base/src/l1_map.rs) and the split_off of
RE-009-node115-abci-history-split-off:

    self.0.insert(height, hash);
    if self.0.len() > 50 {
        let k = match self.0.iter().rev().nth(49) { Some((k, _)) => *k, None => return };
        self.0 = self.0.split_off(&k);
    }

* Observation: the call links in compiled.json bind L1Map::insert to 0x4dd45c0 / 0x4dce8b0, the l1_map Iter::next_back
  (43 calls) to 0x4e2a530 / 0x4e2a4e0, the btree Iter::next_back (7 calls) to 0x514dc20 in both, split_off to
  0x4de5ad0 / 0x4de4a60, BTreeMap::drop to 0x5248d30, _Unwind_Resume to 0x63f0a50 and sdallocx through the GOT.
* Observation (exploration, not in offline.log): the form if let Some((&k, _)) = ...nth(49) { self.0 = self.0.split_off(&k) }
  gives the same instructions but a 0x78-byte frame (8 bytes differ: frame size and the split_off result slot); the
  early-return form above gives the 0x58-byte frame of #115.
* Inference: Raw and Linked are layout stand-ins ([u8; 32]); the real digest types are not known. Legacy symbol names
  carry no type arguments and both instances compile to the same code, so instance and copy are paired by symbol order.

Build device
------------

rustc 1.95.0, edition 2024, opt-level 3, overflow checks, 16 codegen units, ThinLTO, --emit=obj, plus
-Cllvm-args=-import-instr-limit=60.

* Observation (controls in compiled.json and offline.log): with the default import limit (100) the record is 3,851 B,
  because ThinLTO imports btree Iter::next_back (709 B in the probe, another codegen unit) and inlines it into six of
  the seven inlined l1_map next_back steps. With limit 30 the record is 1,064 B (l1_map next_back is not imported
  either). At 60 the btree function stays a call, as in #115, where 0x514dc20 is called seven times.
* Unknown: why #115 does not import 0x514dc20. The option stands for whatever kept it out of the record module in
  the node build (unit layout, crate split or flags). Codegen-unit counts 2 to 32 with the default limit all failed
  in exploration.

Consequence for 0x2d25620
-------------------------

0x2d25620 (catch-up end-of-block step, RE-009-node115-abci-owner-evidence) holds both history records inline, with
L1Map::insert inlined too. This source shape is the input for that function.

Reproduce from the repository root
----------------------------------

    python3 -B research/work-items/RE-009-node115-abci-end-block-history/record.py
    python3 tools/run_tests.py --only tests/test_abci_end_block_history_115.py
    (cd research/work-items/RE-009-node115-abci-end-block-history && sha256sum -c MANIFEST.sha256)

record.py builds twice (bodies must agree), compares, and runs the two controls; --write regenerates bodies.bin and
compiled.json. Objects stay under ignored work/. offline.log has the raw output.
