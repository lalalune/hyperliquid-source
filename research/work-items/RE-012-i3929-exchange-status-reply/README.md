# `exchangeStatus` reply of node #115

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reading only. The target was not run.

## Observed in the target

`0x2b7c760` makes the reply from the state and `0x2f06da0` writes it:

```json
{"specialStatuses":null,"time":1735689600123}
```

- `time` is the block clock at +0x60 of the state in Unix milliseconds. Parts of a
  millisecond are dropped, and a time before 1970 is 0 (`0x2b7c861`).
- `specialStatuses` is null (`0x2b7c868`, `0x2ebff78`) unless the clock is before a
  second time at +0x4e04. Then it is a list with one text,
  `time=<clock> before post_only_until_time=<second time>` (`0x2b7c8ce`).

## In `hl-node`

`exchangeStatus` had a local object with height, root, hashes and counts. It now has
the reply above, with the time that the replay checks use: the latest time of a block
with actions. Height, round and state root were already in `/health`, and the tests
that need them now read them there.

## Limits

- `hl-node` has no post-only deadline, so `specialStatuses` is always null. How the
  target prints the two times was not followed.
- Before the first block with a time, `time` is 0. That is the clock of this engine,
  not a value that the target would have.
- Blocks with opaque payloads carry no time and do not move the clock.

## Checks

```
python3 research/work-items/RE-012-i3929-exchange-status-reply/check.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test block_actions
```

`offline.log` has their output, and four deliberate faults in the source that each
fail a test.
