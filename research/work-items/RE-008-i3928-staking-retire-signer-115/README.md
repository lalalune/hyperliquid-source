RE-008-i3928-staking-retire-signer-115
======================================

Node #115 (Linux x86-64, SHA-256 a6e2897c...5301), component staking, issue #3928.

Result
------
CStaking::retire_signer in probe.rs, built from source with rustc 1.95.0 (two rlib crates,
flags in records.json, 9 codegen units), matches the complete node 115 function
0x3c36ba0..0x3c374dd (2,365 B, the full .eh_frame FDE extent) outside 23 relocation fields:
2,273 of 2,273 non-relocation bytes equal, 2,276 bytes raw equal. Every relocation has the
planned kind, addend, symbol and node 115 destination. offline.log holds the commands and their
full output.

Observations (from node 115 bytes, checked by verify.py)
-------------------------------------------------------
- Arguments: rdi = staking state, rsi = pointer to owner (20 bytes), rdx = pointer to signer
  of 20 bytes. No return value.
- Steps: round = last key of the L1Map of u64 keys and 72-byte values at +0x48, from the ring
  back or the B-tree last leaf, 0 when empty. Force the LazyLock at 0x64f01c0 (initializer
  0x1568de0) and drop the result. Insert the signer into the BTreeSet of 20-byte keys at +0x180:
  search inlined, memcmp 20, VacantEntry::insert_entry 0x370bed0 out of line. Insert or replace
  the value round and owner under the signer in the L1Map at +0x1e8, 56-byte rows: demote a tree
  below 32 rows to a ring with Vec from_iter 0x3db04c0 and dying_next 0x3904f30, ring
  binary_search_by 0x455a9e0, promote to a tree on a miss at 64 rows with BTreeMap from_iter
  0x3883600, ring insert_mut 0x4548f00, tree insert_entry 0x370d5e0. Both ring arms share one
  bounds check: expect_failed with the text "Out of bounds access" at 0x7c624d and the Location
  0x647dc88 = base/src/l1_map/entry.rs line 64 column 17.
- Callers: 0x3c3e77b on unregister and 0x3c3ea49 on signer change, inside 0x3c3d480, as found
  by RE-008-i3928-register-validator-emulation-115, which also names this function retire_signer.

Owner
-----
Registered as staking. The function is a method of the staking state: the same +0x48 history,
+0x180 jailed set and +0x1e8 map are read by the registered staking windows around it,
0x3c35fe0, 0x3c374e0 and 0x3c377b0, and its only callers are the staking validator-profile
handler. The owners table RE-001-node115-function-owners gives only a lead for foundation,
because of the inlined base/src/l1_map/entry.rs Location; the L1Map code is inlined library code.

Inferences: what the source had to look like to give these bytes
----------------------------------------------------------------
- The map is the L1Map model of RE-012-node115-client-cache-map, probe/base/src/l1_map, copied
  to base/l1_map/ with two attribute changes: inline on L1Map::insert, and no inline(always) on
  VacantEntry::insert. With the original attributes the build is 2,226 to 2,466 B at 4 to 8
  units and never matches; source control 7 gives 1,220 B. Without inline(always) the value is
  copied once more in each arm, as in node 115. Whether that packet's own match still holds
  with these attributes was not checked; the node's real attributes are unknown.
- The value is built at the call: self.retired.insert(signer, Retired { round, owner }).
- Rows of the history are a 72-byte stand-in; only their size matters here.
- 9 codegen units is a build device that puts L1Map::insert and entry in the unit of
  retire_signer while the std helpers stay in their own units, as in node 115. Builds with 8 or
  10 units differ, see the unit controls. No claim is made about the node's unit layout.

Not claimed
-----------
- The callees insert_entry, from_iter, dying_next, binary_search_by and insert_mut get no credit
  here. The struct padding, the names and the original source text are not known. No gate in
  research/progress.json changes.

Reproduction
------------
    python3 -B research/work-items/RE-008-i3928-staking-retire-signer-115/verify.py
    python3 -B research/work-items/RE-008-i3928-staking-retire-signer-115/verify.py --static
    python3 -B -m unittest tests.test_staking_i3928_retire_signer_115 -v

The full mode needs rustc 1.95.0 and builds 11 times; --static rechecks the committed body.
