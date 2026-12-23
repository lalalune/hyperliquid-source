RE-010-node115-l1map-dedup-row104

Node #115 0x2319890 (569 B, FDE extent, no relocations) is Vec::dedup_by with the last-wins closure of
L1Map::from_iter (equal keys: swap the rows, drop the earlier one) over 104-byte Copy rows with a u64
key. probe.rs is the probe of RE-010-node115-l1map-dedup-rows with one added instance, build104,
whose rows are a u64 key and a [u64 x 12] value. Same rustc 1.95.0 rlib flags: codegen-units 16,
overflow checks, -import-instr-limit=50. verify.py rebuilds it and compares with the target: 569 of
569 bytes equal, 569 raw-equal. The three dedup_by bodies of the earlier packet stay equal in this build.

Owner: component foundation (L1Map); the caller 0x2cfcc30 (363 B) is a registered foundation
L1Map::from_iter. The function is alloc dedup_by code, so the window carries dependency rust-alloc.

Observations (from the target)
- Rows are 0x68 B; the key is the u64 at +0; on an equal key the 96 value bytes are swapped
  (16-byte moves on the first duplicate, 8-byte moves in the shifting loop), nothing is dropped.

Not established
- The value type: a [u32 x 24] value gives the same 569 bytes (verify.py --alt-value, offline.log),
  so only "96 Copy bytes, alignment at most 8" is known.

Commands: python3 verify.py --self-test (records against the target, 4 negative controls; the
relocation controls do not apply to a body without relocations), --rebuild, --alt-value, --generate.
