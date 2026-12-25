# RE-006 #3911 · Blind values for transport fields that were only read, wave 2

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run. Nothing built is run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux.
- Claim: observation. No window, registry entry or gate changes.

## Question

After [wave 1](../RE-006-node115-transport-4of4-dec24-read-fields-wave1/README.md) 359 transport fields were still only read from #115. 132 of
them lie in 18 windows for which wave 1 had no source. What do the sources of the larger ones say?

## Result

Eight windows with 96 such fields ([records.json](records.json)): **64 placed blind and equal, 3 placed wrong, 29 open. 295 transport
fields are still only read.**

| Windows | Function | Source | equal | wrong | open |
| --- | --- | --- | ---: | ---: | ---: |
| 0x476f4a0 0x476f710 0x476f920 0x2d4e520 | report line writers | RE-012-node115-report-lines | 25 | 1 | 13 |
| 0x4774800 | JSON frame of the total report | RE-012-node115-json-framing | 20 | 2 | 1 |
| 0x4e465a0 0x4e49490 | `maybe_block_in_place` | RE-012-i3911-net-utils-maybe-block-in-place-wave3 and others | 8 | 0 | 12 |
| 0x59db3a0 | `RateBuckets::charge` | RE-012-node115-rate-charge | 11 | 0 | 3 |

- **Wrong:** two name another copy of `drop_in_place<io::Error>`. At 0x4774800+967 the build has another form of
  `RawVecInner::do_reserve_and_handle`, as in the other report writers of wave 1.
- **Open:** in the writers mainly calls to `node115_base` functions that the source has as stand-ins; in `maybe_block_in_place` the drop glue
  that other functions share, and a Location with several equal copies.

## Method

Rules, acceptance and checks are those of wave 1, whose `verify.py` this packet runs; all 158 windows are `0xCC`. They were not changed for these
windows. The two `maybe_block_in_place` windows use the rules of [raw-equal wave 2](../RE-006-node115-transport-4of4-dec24-raw-equal-wave2/README.md),
and a guess among equal copies again has to pass `local`.

- The report writers have the code of #115 only with `src/net-utils` of revision 64667fec4e, which `git archive` extracts. The steps are those of
  [unwind-sweep-transport-builders](../RE-002-i11364-unwind-sweep-transport-builders/README.md). There the lock file names a registry; here every
  package is replaced by the copy in this repository, and tokio is built without its `signal` and `process` features.
- [harness/rate-charge](harness/rate-charge) is a new Cargo root for the unchanged sources of RE-012-node115-rate-charge, whose lock file names a registry.
- Final programs are not linked ([cc](cc)); jemalloc is only declared.

## Limits

- The limits of wave 1 hold. Trials on these windows came before the packet; they chose the sources, not the rules.
- `--rebuild` of the report writers needs a git history with revision 64667fec4e.
- The source positions that stand for the panic Locations of `maybe_block_in_place` are inputs of raw-equal wave 2.
- Ten windows with 36 fields are still without a source here. For 0x422fe40 and 0x5a2fa70 a trial build of
  RE-010-i3912-direct-action-serializers settled one of 2 fields and is left out for its build time.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-read-fields-wave2
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # three sources twice, about a minute
    python3 -m unittest tests/test_transport_4of4_dec24_read_fields_wave2_115.py

[offline.log](offline.log) is the output of the second command.
