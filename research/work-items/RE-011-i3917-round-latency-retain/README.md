# RE-011 #3917: the round latency retain at 0x514ef40, meaning known, bytes not matched

Component `bridge` worker packet for issue #3917; the code belongs to `consensus`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed.

**This is a partial result. It registers no window.** `0x514ef40` (6,032 bytes) is the one code target of the counted
bridge functions that has no window. Lane i3926 left it to this lane.

## What the function does

`0x514ef40` is `btree_map::ExtractIf::next` of `L1Map<u64, Round>::retain` with the closure inlined. The ring half calls the
same closure out of line at `0x57d4af0` (2,700 bytes, no window either). For each round:

1. If `round.at + 0.2 s > now`, the round stays (`0x514efe0..0x514f13d`; a sum past the calendar becomes `NaiveDateTime::MAX`).
2. Otherwise it is removed. The set of members is copied (`0x514f2f7`).
3. For each vote `(user, at)` of the round: `latency = max(0, at - round.at)` in seconds, and 0 when it is not finite. A
   user without a statistics row is skipped. The others get a line `(round number, latency, round.at)` in their log.
   With `latency < 0.2` the last vote time is raised to `at`, the average takes the sample, and the user leaves the copy.
   A round number above the last one stored replaces it, together with the latest latency.
4. If `now > start`, each member that is still in the copy gets a sample of 0.4 s.

The function touches no bridge field. The bridge inventory reaches it through a shared caller.

## What agrees and what does not

`verify.py` builds the probe (`cons/src/rounds.rs`) and checks that the calls agree in order and target up to the log
write and the average, and that both have two binary searches and two samples. The bodies have 6,070 and 6,032 bytes.

- The node inlines `IntoIter::dying_next` in the loop of step 4; the probe calls it.
- The node keeps the deadline by pointer and copies `at` and `round.at` once more before the subtraction.
- The node keeps the state of the vote iterator in memory, the probe in a register.

Forms that were tried for step 4: `for user in missing` (6,820 bytes and more), `while let` (6,812), `for user in &missing`
(5,302), `into_iter().for_each` (6,019 to 6,083, the nearest). Import limits 25, 40, 60 and 150 are further away than 100.
`TimedEma::observe` at `0x5a72580` (846 bytes) is open too: the probe has 799 bytes.

Names are inferred. The tests in `cons/tests/` state the rules above; the expected values come from reading the instructions,
not from running the node.

## Reproduce

```sh
P=research/work-items/RE-011-i3917-round-latency-retain
(cd $P && sha256sum -c MANIFEST.sha256)
python3 -B $P/verify.py
cargo +1.95.0 test --offline --locked --manifest-path $P/Cargo.toml -p cons --features model
```
