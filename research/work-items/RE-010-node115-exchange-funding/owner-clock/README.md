# RE-010 #3919 exchange funding owner clock

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3147ac82037b0758c9697fdfe4d6ca0bd0ba9a95. MIT. From the repository root

    d=research/work-items/RE-010-node115-exchange-funding/owner-clock
    bash "$d/run.sh" >work/owner.log
    cmp "$d/offline.log" work/owner.log
    (cd "$d" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: periodic.py starts the distribution guard with projected
milliseconds. The read/reset crate previously accepted projected time
only for sampling. FundingTime now accepts the three original words
and drives the separate distribution interval using SampleInterval.
The static evaluator starts inside the 0x2bdf8f0 FDE at ELF VA 0x2bdfa26
and follows the original instructions through the branch at 0x2bdfb4d.
The signed packed year and nine ordinal bits feed a Gregorian day
calculation. Low flags do not enter the arithmetic. The seconds word is
unsigned. Nanoseconds truncate to milliseconds before the signed clamp.
The two DIV paths compare against the old owner +0x4160 and commit only
strict advances. A jump enters once. The skipped destination is 0x2be0629.

Runtime logs: offline.log includes tool versions, source hashes, original
bytes and all cases as date seconds nanos period previous millis taken
stored. The first five columns alone feed the Rust driver.

Test results: all 418 rows agree in debug and release with seven crate
tests in each. Cases include the 32-bit rollover, negative years, leap
seconds and synthetic invalid words. Both zero periods fault before a
store and are excluded by NonZeroU64. Clamp, narrow store, wide store and
equal-bucket branch mutations each break comparison.

Static only. No calendar validation, timer effects, native execution,
compiled comparison, masks, registration or gate change. Next follow
the original words through the 0x2bdfe9e settlement call and check the
bucket after interrupted distribution.
