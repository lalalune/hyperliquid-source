# RE-001: do recorded #115 rebuilds still reproduce?

- Components: foundation, transport, storage, risk, orderbook and action-wire evidence. Issue: #3929.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source: `main` at `73440b1cb`, rustc 1.95.0.
- Claim status: observation. No gate, window or byte count changes.

Two faults can make a stored comparison impossible to repeat. This packet looked for both and rebuilt the
affected packets in empty directories. [results.tsv](results.tsv) has one row per packet.

## Objects left from an earlier source

The [`Action` serializer record](../RE-010-alt-action-serializers/README.md#correction-of-the-first-record) had
counted matches from old objects in its build directory. Of 205 packet scripts that search compiled objects, 12
run Cargo themselves and showed no sign of clearing or checking the directory. Nine of those supply registered
windows. All nine give the same machine code from an empty directory, so the fault was limited to that record.
The check for a guard was a text search, and scripts that search objects built by a separate command were not
rebuilt here.

## Stale lock files

Of 733 tracked packet locks, 18 no longer fit their manifests, so the documented `--locked` build stops before
compiling. The cause is a later change to a shared crate, mostly new local dependencies below
`src/node115-base`. A trial refresh of all 18 only added packages; no version changed.

Sixteen were then built in new directories and compared with their records. "Matched" means a function the
record compares successfully with the target. Drafts are functions it lists as not matching.

- **Repaired, 5 packets.** The refreshed lock builds, and the recorded machine code comes back.
- **Same code, lock left, 10 packets.** Every matched function still comes out of the current source. Five of
  these locks are pinned by digest in other packets, and changing them would break those records. The other
  five replay scripts stop because a draft or helper symbol changed, so a new lock alone would not make them pass.
- **Two functions lost, 1 packet.** `tcp-client` no longer produces 0x4ee5320 (156 bytes, a tokio drop) and
  0x5a5b2e0 (198 bytes, the cancelled `Client::connect` future). Reverting the latest change to `client.rs` and
  `deadline.rs` (`278efd6ed`) does not bring them back, and the cause is open. Both addresses stay registered
  from other packets.
- **Not run, 2 packets.** The table says what each needs.

For the packets whose script stops early, each recorded matched body was searched in the new objects. A hit
means equal bytes outside its relocation fields; operands were not resolved again.

Another 293 locks name crates.io packages that were not in the local Cargo cache. They were not checked.

## Reproduce

```sh
git ls-files 'research/work-items/*Cargo.lock' | grep -v /vendor/ | while read -r lock; do
  cargo +1.95.0 tree -q --locked --offline --manifest-path "${lock%.lock}.toml" >/dev/null 2>&1 || echo "$lock"
done   # also lists locks whose packages are not cached
python3 tests/test_clean_rebuild_recheck_115.py
```

Each packet's README has its own rebuild command; every run here used a new directory. The test checks that
the five repaired locks list every dependency `src/node115-latency-ema-projection` now has, and that a lock without them fails.

## Evidence

Change types: non-ui. Proof of change: the five repaired packets could not be built with `--locked` before.
