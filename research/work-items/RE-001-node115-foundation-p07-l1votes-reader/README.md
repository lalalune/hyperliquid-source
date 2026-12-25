# RE-001-node115-foundation-p07-l1votes-reader: validatorL1Votes reader 0x2666fe0

Status: 1 window, 0x2666fe0..0x2667135 (341 B, 319 raw-equal), relocation-qualified against a compiled body (rustc 1.95.0):
every byte outside the 24 relocation-field bytes is equal. Component info-api: the only callers are the two direct calls
at 0x2a59932 and 0x2a59a4e inside the validatorL1Votes read closure 0x2a59830 (registered by
RE-012-info-profiled-reply-reads-115, whose README names 0x2666fe0 as that closure's reader); the owners table gives
component:info-api. Found on the foundation-p07 part list (address proximity only).

## Observations (from #115, offline.log)
- Argument: a chain pointer (the closure passes [r14+0xb00]); result: a 24-byte Vec returned through sret, with the sret
  pointer also returned in rax.
- The map at chain +0x4bc8 is a two-variant enum with a niche in the first word (i64::MIN selects the BTreeMap variant:
  root, height, length at +0x4bd0/+0x4bd8/+0x4be0; otherwise a VecDeque cap, ptr, head, len) of 0x130-byte rows; the
  iterator is built inline (tag 2 for the VecDeque slices, 0/1 for the BTreeMap front handle).
- The iterator is collected by 0x2360db0 (1,776 B, single caller 0x26670c7), which maps each row to a 0xe0-byte value
  (clone of the 0xb0-byte key, a 0x20-byte value from the vote state, a millisecond time from a date/secs/nanos triple at
  value +0x70 clamped at 0, a byte from value +0x7c).
- The Vec is then stable-sorted: length < 2 returns, length <= 20 calls insertion sort 0x26d1ec0 (single caller
  0x2667106; two arguments, offset 1 and the empty comparator folded in; compares the u64 at +0xd0) and longer
  inputs call driftsort_main through GOT slot 0x64e5fc0 (-> 0x4f3fc50, already registered by p06-l1map-readers).
  Cleanup drops the Vec (0x26a8010) and resumes.

## Source shape (inference, proved by the compare)
harness/src/main.rs validator_votes: chain.l1_votes.iter().map(reply::row).collect::<Vec<_>>() then
vstate::sort_rows (an inline helper: rows.sort_by_key(|r| r.expire_time)). Build devices that decide the bytes, each
checked by a control in variants/ (offline.log):
- the row type and its sort helper live in a separate crate (vstate) built with -Zshare-generics=yes
  (share-generics.sh, RUSTC_BOOTSTRAP=1, the device used by RE-001-i3917-bridge-selection-sets): the bin then reuses
  vstate's driftsort_main (GOT call) and makes its own insertion sort;
- codegen-units 7 for the bin crate, with the filler functions in harness/src/fill.rs (a build device, not a claim
  about #115), puts the reader and insertion sort in one unit and the collect in another; this gives the two-argument
  insertion sort and keeps the collect out of line (v1: 16 units gives the 4-argument call, 18 differing lines);
- the reader's address is taken in main (v3 without it: LLVM drops the mov rax, rbx; in #115 the callers are in
  another unit, which also keeps it);
- v4: writing sort_by_key in the reader instead of the vstate helper inlines everything (352 lines);
- v2 (no shared generics) shows no instruction-text difference under the control's normalisation, which ignores call
  operands; the GOT-versus-direct driftsort call is decided by the relocation compare (pack.py), not by v2.

## Stand-ins (not claims about #115 code)
- Chain (repr(C) padding to put the map at +0x4bc8), Action (0xb0 B), VoteState (0x80 B), Voters, VoteOut (0xe0 B,
  u64 expire_time at +0xd0) and every name are layout-equivalent stand-ins.
- Declared stand-in callee (select.json): the collect Vec::from_iter (spec_from_iter_nested), whose compiled body
  (1,381 B) differs from #115's 0x2360db0 (1,776 B). The insertion sort and the Vec drop compile equal to the #115
  destinations (relmatch outcome equal); driftsort_main and panic_in_cleanup are undefined in the object (unverified).

## Reproduce
From the repository root: bash research/work-items/RE-001-node115-foundation-p07-l1votes-reader/build.sh TMPDIR/vr, then
python3 research/work-items/RE-001-node115-foundation-p07-l1votes-reader/pack.py TMPDIR/vr (writes windows.json,
bodies.*, the shard and the registry pins). Test: python3 tools/run_tests.py --only
tests/test_foundation_p07_l1votes_reader_115.py. Controls: python3
research/work-items/RE-001-node115-foundation-p07-l1votes-reader/variants/run.py. Facts: evidence.py. All commands
and outputs are in offline.log. The captured binary was never executed.

## Unknowns
- Real names and full types of the vote map, its key and value, and the reply row; whether the map closure is a closure
  or a function; the real crate split behind the shared driftsort_main.
