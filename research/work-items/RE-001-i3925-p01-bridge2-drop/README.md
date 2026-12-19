RE-001-i3925-p01-bridge2-drop
=============================

Issue #3925, part list vaults-p01. Two #115 functions, 653 bytes each, match the drop glue rustc 1.95.0 compiles for the
Bridge2 bridge-state type of the RE-001-node115-state-type-drop-glue harness, outside their 22 relocation fields (1,137
of 1,306 bytes raw-equal; every byte outside a relocation field is equal). They are compiler-generated drop glue for a
bridge type. They were on the vaults-p01 list only by address proximity. They are registered as component foundation,
dependency rust-core, like the sibling VoteTrackerInner and L1Map drops of that harness.

Windows
-------
- 0x3025530..0x30257bd (653 B) and 0x3f381d0..0x3f3845d (653 B): `core::ptr::drop_in_place::<Bridge2>`. The two copies
  have identical code. They differ only in call destinations, and the per-relocation verdicts are the same for both
  (census.json).

Observations (from #115, checked by packet.py for each relocation of copy 0x3025530)
------------------------------------------------------------------------------------
- function equal: the VoteTrackerInner drops 0x3021520, 0x301f600, 0x301c230, 0x301d9d0 and 0x301aa20, the
  L1Map<EthEventId, FinishedDeposit> drop 0x3003bd0, the L1Map<CValidator, DepositStats> drop 0x3008f50 and the
  L1Map<UserNonce, Time> drop 0x30338f0. GOT panic_in_cleanup is equal. _Unwind_Resume goes through the PLT.
- _rjem_sdallocx is reached through GOT 0x635de30. The allocator is only declared in the harness, not built.
- Two differ: `btree::map::IntoIter::dying_next` (0x390f750 and 0x390b960; 958 B in the rebuild, 938 B in #115) and
  the BTreeMap Drop at 0x3932310 (849 B against 849 B, bytes differ). Those callees are not claimed here.
- The inlined part is an L1Map drain (a dying_next loop plus sdallocx) and a VecDeque buffer free.

Method
------
rebuild.sh copies the RE-001-node115-state-type-drop-glue harness, unchanged apart from removing three lines: the
`walk::<CValidator, DepositStats>` call in l/src/bridge.rs and the two `keep_map::<CValidator, DepositStats>` calls in
k/src/kinds.rs. The resulting file digests are printed in offline.log. With those lines removed, the
L1Map<CValidator, DepositStats> map has fewer never-inlined users, and the Bridge2 drop takes the #115 shape. This is
a build device that sets the inlining context; it is not a claim about the node source. rustc 1.95.0, the harness
profile, CARGO_INCREMENTAL=0. No relocation value is taken from #115 to build the bodies. packet.py (the same script
as the other p01 packets) selects the bodies, checks the relocations and rejects every one-bit change of the
raw-equal bytes.

Reproduce
---------
    sh research/work-items/RE-001-i3925-p01-bridge2-drop/rebuild.sh $TMPDIR/somewhere   (offline cargo registry, about 4 min)
    python3 -B research/work-items/RE-001-i3925-p01-bridge2-drop/packet.py --verify       (saved bodies against #115)
