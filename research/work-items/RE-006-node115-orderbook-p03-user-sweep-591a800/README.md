# RE-006 node #115: book user sweep twins 0x591a800 / 0x591ad20 (partial, unequal extent)

Component: orderbook. Both twins are called from the dex-registry sweep (callers 0x54dcc1b / 0x54dcecb; the
registered copy node115-dcopy-54dcd30 calls 0x591ad20). owners.tsv only has a sysroot:core lead (inlined
overflow-check panic locations), which is not the owner of this code.

## Observations (from #115 disassembly; numbers recorded in offline.log and compiled.json)

- 0x591a800..0x591ad1f and 0x591ad20..0x591b23f, 1,311 B each, frame sub rsp, 0x378. The two bodies are identical
  apart from one callee: the per-order cancel is 0x58e36c0 in the first and 0x58e2a80 in the second.
- Shape: rows: Vec<(User, u64)> (32 B rows). For every (user, state) in the book's users L1Map, the waiting map
  rows with status 10 are appended by the registered extend 0x5b6d440 (called, not inlined). Then the slab
  (Vec of 0x110-byte entries; tag 2 = vacant, status at +0x68, oid at +0xf0, user at +0xf8) is scanned inline with
  an overflow-checked count and reserve(1) via 0x5963a10. Each row is then cancelled with reason 2, the rows are
  dropped and a marker event (tag 3, niche 0x8000000000000002) is pushed to the 0x2b8-byte event Vec.

## Result (partial)

record.py builds sweep.rs with rustc 1.95.0 (rlib at 1 codegen unit, thin-LTO bin, post-LTO object read;
nothing built is run). Both built twins are 1,203 B with frame 0x358. 156 of 289 #115 instructions are equal
with registers masked (114 with operands exact). This is NOT a match.

## Inferences and unknowns

- Type layouts are inferred from field offsets; names are guesses. The cancel callees are placeholders.
- Known gap: the build calls the users Iter::next out of line (with btree next inlined in it); #115 inlines
  Iter::next and calls btree next 0x5135280. The slab loop also differs (#115 checks the count before the tag test).
  Tried without a fit: inline on Iter::next (btree next is then inlined too, 1,729 B), more users-iter callers,
  address-taken btree next, import-instr-limit 60/30, 2..64 codegen units. Likely a codegen-unit partition
  question; the RE-012 cgusim is the next tool.

## Reproduce

    python3 research/work-items/RE-006-node115-orderbook-p03-user-sweep-591a800/record.py --out SCRATCH

tests/test_orderbook_p03_user_sweep_591a800_115.py checks the bodies, the records and the registry windows.
