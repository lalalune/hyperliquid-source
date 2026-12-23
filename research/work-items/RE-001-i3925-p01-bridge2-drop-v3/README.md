# RE-001-i3925-p01-bridge2-drop-v3: third drop_in_place::<Bridge2> copy 0x3d09390 (EXTENT MISMATCH, partial)

Status: **partial**. The #115 function 0x3d09390..0x3d0975a (970 B, complete FDE) is rebuilt from source as a
967-byte function. It is registered with comparison_mode extent-mismatch: both complete extents are kept, and no
aligned byte metric or raw-equal credit is claimed.

## Observations (from #115)
- Same Bridge2 field offsets as the two matched copies 0x3025530/0x3f381d0 (RE-001-i3925-p01-bridge2-drop), but
  the first field, eth_id_to_deposit_votes (VoteTrackerInner<HardQuorum, EthEventId, UserUsd, ..>), is dropped
  inline instead of by a call. It calls the VoteTracker drops 0x3cfc440, 0x3cff560, 0x3cfa790 and the BTreeMap
  drop 0x393d320 (see notes for the full field map).
- Callers 0x3c2f415, 0x3cf116a, 0x3cf1d0d, 0x3d14dda, 0x3d1597d (inside unregistered bridge functions).

## Rebuild (inference: build device, not a claim about the node source)
rebuild.sh runs the RE-001-i3925-p01-bridge2-drop recipe (the RE-001-node115-state-type-drop-glue harness minus the
three L1Map<CValidator, DepositStats> users) and also deletes the two keep:: users of
VoteTracker/VoteTrackerInner<HardQuorum, EthEventId, ..> from kinds.rs, so that tracker drop has no out-of-line
user and inlines into the Bridge2 drop. The Bridge2 drop is then 967 B.

## The residual (unknown)
The rebuild keeps the pending-deposit VecDeque capacity and pointer (+0x30/+0x38) in r13/r15 across the two slice
drop calls; node 115 reloads both from the struct (one more saved register and a 0x60 frame), 3 bytes longer.
The changed register assignment runs through the body: only 112 of the 248 target instructions are equal in
sequence after normalising call, jump and rip-relative targets (offline.log, insdiff.py).
This is the same scoped-noalias forwarding class as other near misses in this lane; not solved.
offline.log records the build, the sizes and the instruction diff.
