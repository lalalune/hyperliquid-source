RE-008-i3928-staking-delegate-rewards-115
=========================================

Node #115 (Linux x86-64, SHA-256 a6e2897c...5301), component staking, issue #3928.

Result
------
CStaking::delegate_rewards in probe.rs, built from source with rustc 1.95.0 (two rlib crates, flags in
records.json, 4 codegen units), matches the complete node 115 function 0x3c37ae0..0x3c38360 (2,176 B, the
full .eh_frame FDE extent) outside 17 relocation fields: 2,108 of 2,108 non-relocation bytes equal, 2,113
bytes raw equal. Every relocation has the planned kind, addend, symbol and node 115 destination. The frame
program (61 bytes, trailing padding dropped) and the exception table (7 call sites with their landing pads,
action bytes) are equal too. offline.log holds the commands and their full output.

Observations (from node 115 bytes, checked by verify.py)
-------------------------------------------------------
- Arguments: rdi = result map, rsi = staking state, edx = chain byte, rcx = context with a 12-byte time at
  +0x60, r8 = Vec of 56-byte rows: amount u64 at 0, user at 8, validator at 0x1c, flag byte at 0x30.
- Per row: totals[(user, flag)] += amount in an L1Map, then one call of the token delegation ledger
  0x3c34fd0 (GOT slot 0x64e7e70) with the delegate request; a returned error is dropped and the loop goes on.
- The sum is checked. On overflow the report 0x4524e40 gets the record at 0x6487460, l1/src/qtys/mod.rs
  line 835, and the sum saturates.
- L1Map::entry is inlined: a tree below 32 rows is demoted to a ring (0x3db7410, 0x3912af0), the ring is
  searched (0x45539a0), a miss at 64 rows promotes to a tree (0x388b2b0). Entry::or_default 0x3f174c0 is
  called. Behaviour was already executed on target bytes in RE-008-i3928-reward-delegation-emulation.

Owner
-----
Registered as staking. The only caller is the staking reward distribution 0x422abf0, the function takes the
staking state and calls the registered staking window 0x3c34fd0. The inlined-Location tables (RE-001-node115-fde-component-ownership)
give a lead for assets only because of the inlined l1/src/qtys/mod.rs record of the amount type.

Inferences: what the source had to look like to give these bytes
----------------------------------------------------------------
- base/l1_map.rs is src/node115-base/src/l1_map.rs with one added attribute, inline(never) on
  Entry::or_default. Without it or_default is inlined and the build is 2,569 B.
- The entry is taken by a small function that receives the flag as a bool argument (totals_entry). Written
  in place, the node's and $1,%al on the flag is missing from the build. Its real name and place are unknown.
- The error type has 16-byte alignment, a 16-bit tag and 0x1a2 as the first free tag value; the first word of
  the time is non-zero, so the request is copied as the node copies it.
- The ledger error is matched with if let Err, not discarded with let _.
- 4 codegen units and the users module, a second caller of the ring search, are build devices. Builds with 3
  or 5 units differ, see the unit controls. No claim is made about the node's unit layout.

Not claimed
-----------
- The callees get no credit here. Field names, padding, the error variants and the original source text are
  not known. No gate in research/progress.json changes.

Reproduction
------------
    python3 -B research/work-items/RE-008-i3928-staking-delegate-rewards-115/verify.py
    python3 -B research/work-items/RE-008-i3928-staking-delegate-rewards-115/verify.py --static
    python3 -B -m unittest tests.test_staking_i3928_delegate_rewards_115 -v

The full mode needs rustc 1.95.0 and builds 14 times; --static rechecks the committed body.
