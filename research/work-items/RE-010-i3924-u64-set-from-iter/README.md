RE-010 #3924: BTreeSet of u64 from_iter, 0x53497f0 and 0x5347b00
================================================================

- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
- Claim: two complete .eh_frame FDEs match a rustc 1.95.0 rebuild in every byte outside their relocation fields:
  0x53497f0..0x53499d0 and 0x5347b00..0x5347ce0 (480 B each, 457 raw-equal each, 6 relocations each; see offline.log).
  Both are standard-library code (alloc's BTreeSet FromIterator for u64 keys), registered with component dex-registry
  (their only callers) and dependency rust-alloc, like the calling try_process windows of RE-010-node115-btreeset-key-collect.
- Static ELF reads and an offline build only; the node was not executed.

Observations
------------

- Each function copies a 56-byte GenericShunt to the stack, collects it into a Vec of 8-byte keys (0x5b302c0 in
  0x53497f0, 0x5b30620 in 0x5347b00), returns an empty set (and frees the buffer) for no keys, sorts with an inlined
  insertion sort up to 20 keys (unsigned compares) and calls driftsort_main through GOT slot 0x64e4de8 above that,
  then calls the BTreeMap bulk build 0x51d16e0. Apart from the Vec::from_iter call the two bodies are identical.
- Callers: 0x53497f0 only from 0x50f9964 (inside the registered try_process 0x50f9920), 0x5347b00 only from 0x50fb124
  (inside 0x50fb0e0). The harness pairs them the same way: the Keys collect calls the first, KeysB the second.

Rebuild
-------

sets.rs is RE-010-node115-btreeset-key-collect/sets.rs plus one reference to sorts::sorted. sorts.rs sorts a slice
of u64 and is built with -Zshare-generics=yes (RUSTC_BOOTSTRAP=1), so the collect calls its driftsort_main through
the GOT, the method described in RE-001-i3917-bridge-selection-sets. sets.rs is built as a bin object with thin LTO,
overflow checks, 4 codegen units, v0 symbols and --cfg timed; tikv-jemallocator comes from the
RE-010-node115-end-block-caller harness lockfile.

Bounded local probes (not part of this packet's log): with the caller packet's own 16 codegen units the from_iter is
shorter (the insertion sort is not unrolled by two and driftsort is called directly without sorts.rs); 4 and 8 units
give the node's body, 1, 5 and 32 do not.

Commands
--------

- python3 research/work-items/RE-010-i3924-u64-set-from-iter/verify.py (replay against the node)
- python3 research/work-items/RE-010-i3924-u64-set-from-iter/verify.py --build (fresh offline rebuild equals rebuilt.hex)
- python3 tools/run_tests.py --only tests/test_action_dispatch_i3924_u64_set_from_iter_115.py

offline.log holds the output of verify.py --write.

Unknowns
--------

- The key is any 8-byte type ordered as an unsigned integer; the source iterator is the caller packet's stand-in.
- The two callers' source iterator types (and so the Vec::from_iter callees 0x5b302c0 and 0x5b30620) are not matched here.
