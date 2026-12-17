# RE-012 · Scheduled channel replay for #3927

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

[The three forwarding loops](../README.md) retain the queue head through the
deadline, including a signed interval across a leap second. The existing
priority helper uses a different queue discipline. The integrated channel
uses the reconstructed base scheduler and its timer semantics.

The #11149 driver originally required an absent sibling packet's manifest
and a lock for an older path graph. An initial locked build on
`915642e096846e6e41e6891b1e8e2e335051412e` failed with Cargo exit 101.
This directory contains the original probe manifest and an updated lock.
To reproduce the lock, start with
`research/work-items/RE-012-node115-gossip-verify-peer/probe.lock` from
`aa3f809232a9bc21b84802f8733004e7b913e34c`. With the paths in the build
script and dependencies cached, run `cargo +1.95.0 metadata --offline
--format-version 1 --filter-platform x86_64-unknown-linux-gnu` in the probe
directory. This added three local packages for storage keys, Snappy and
xxHash and refreshed local dependency edges. The locked registry versions
and checksums stayed unchanged.

The [Linux log](linux.log) records two isolated, offline release builds
at that main revision with the scheduled and forwarding modules exported.
The [comparison](../verify.py) reproduced all 599 target schedules and
23,928 output bytes, 19 changed-instruction controls, and 512 sender tags.
Each run delivered 5,002 items in order on a paused Tokio clock. Nothing
was sent through 999 milliseconds. The first item became due at one second.
No captured executable ran and no public connection was opened by the tests.

The [static audit](independent.log) and [instruction list](changes.tsv)
were produced separately on macOS. The [local poll replay](replay.log)
used the comparison driver's polling loop and no Tokio trial.
[Three Rust mutations](negative.log) show that the samples detect
absolute instead of signed intervals, a reversed send outcome and faulty
time conversion. These checks leave concurrent scheduling, destructor
coverage, caller integration and binary identity open.
