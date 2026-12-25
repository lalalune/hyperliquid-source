RE-008-i3928-staking-newest-epoch-115
=====================================

Node #115 (Linux x86-64, SHA-256 a6e2897c...5301), component staking, issue #3928.

Result
------
newest_epoch in probe.rs, built from source with rustc 1.95.0 (two rlib crates, flags in
records.json), matches the complete #115 function 0x36c8780..0x36c8a05 (645 B, the full
.eh_frame FDE extent) outside 2 relocation fields: 637 of 637 non-relocation bytes equal,
639 bytes raw equal. Both relocations are PLT32 calls to the B-tree Iter::next instance at
0x37c6220 (registered as node115-w20-sysroot-mono-37c6220, rust-alloc). offline.log holds
the commands and their full output, including the rejected controls.

Observations (from #115 bytes, checked by verify.py)
---------------------------------------------------
- Argument rdi = &L1Map<u64, Snapshot> (Small VecDeque variant, Large BTreeMap variant in the
  capacity niche: the neg/jno test of the first word). Rows are 0x38 bytes, the key at +0.
  Returns Option<u64> in rax:rdx.
- The first item is taken with the L1 iterator next inlined (VecDeque arm inline, B-tree arm a
  call to 0x37c6220), then the iterator is moved (nine words) into an inlined fold that keeps
  the larger key (ja keeps the old maximum, so ties take the later row, as Iterator::max does).
- 0x36c8780 is reached only through the GOT slot 0x64e50f0, from six call sites: 0x239912c,
  0x2bdf977, 0x53446dc, 0x53448ec, 0x54a9d03, 0x54b6737. At 0x2bdf977, 0x54a9d03 and 0x54b6737
  the caller first calls the registered staking snapshot step 0x36cab90
  (RE-008-i3928-staking-snapshot-step-115) with the same rdi and calls newest_epoch only when
  it returned true. The snapshot step's history field is at +0 of that store, so both read the
  same L1Map<u64, Snapshot>. Component staking rests on that shared store.

Inferences (what the source had to look like for these bytes)
-------------------------------------------------------------
- history.iter().map(|(k, _)| k).max().copied(): the maximum is taken over &u64 (pointer
  compares, final load), not over copied values (source controls 2 and 3: 337 B and 606 B).
- L1Map::iter carries the inline attribute (source control 1: without it 661 B). The rest of
  base.rs is src/node115-base/src/l1_map.rs.

Build devices (not claims about #115's build)
---------------------------------------------
- -Cllvm-args=-import-instr-limit=50 for the probe crate. With LLVM's default of 100, ThinLTO
  imports the B-tree next and inlines it at both sites (flag controls). sweep.py: limits 40
  to 97 give 645 B, 98 to 100 give 1,206 B, so the summary of that next is 98 instructions. In #115 it stayed a call, which
  a larger summary or another unit layout in the real crate would explain; which one is not
  known.
- codegen-units=2 and the users module (eight BTreeMap<u64, Snapshot> range users): they put
  the B-tree Iter::next, init_front and next_kv instances in one unit and newest_epoch with
  Map::fold in the other. Removing four users gives 1,050 B (source control 4).
- Snapshot is a 48-byte layout stand-in (the snapshot step packet has its real fields: a
  validator L1Map and a chrono NaiveDateTime); this function never reads it.

Not claimed
-----------
- Names and the original source text. The B-tree next 0x37c6220 is a dependency window
  registered elsewhere and gets no credit here. No gate in research/progress.json changes.

Reproduction
------------
    python3 -B research/work-items/RE-008-i3928-staking-newest-epoch-115/verify.py
    python3 -B research/work-items/RE-008-i3928-staking-newest-epoch-115/verify.py --static
    python3 -B research/work-items/RE-008-i3928-staking-newest-epoch-115/sweep.py
    python3 -B -m unittest tests.test_staking_i3928_newest_epoch_115 -v

The full mode needs rustc 1.95.0 and builds eight times; --static rechecks the committed body.
