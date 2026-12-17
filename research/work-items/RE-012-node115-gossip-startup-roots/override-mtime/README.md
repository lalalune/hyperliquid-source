# RE-012 #3927 — Timestamp errors after gossip override selection

Component `node-runtime`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `40621471e813fc866f019175424ad69b8938b64e`. Can a selected
`override_gossip_config.json` with an invalid modification time fall back
to the Testnet roots, or reach the JSON decoder?

## Observations

[Static output](static.log) uses linked ELF virtual addresses in hex.
The [selector](../README.md) tests regular-file status at 5645036.
Only the failed probe branches at 5645052 to the chain table. On success
56450c3 calls 57d25e0, which requests fresh metadata through 64e0a10
at 57d260d. The [timestamp producer](../../RE-001-node115-foundation-modified-time/README.md)
at 15027d0 sends a negative elapsed time to 14cc830 and a nonzero upper
seconds word to 14cc9f0. Both return tag 1 with an error at +8.

At 57d2613 tag 1 takes the short path through 57d261f directly to
57d2652, bypassing the decoder at 57d263d. A decoder failure reaches
the same stores of error and tag 2. At 56450d0 tag 2 falls through.
The caller saves the error at stack +88, formats it through 1456ae0
at 564531d and returns tag 41 with filename and detail at +8 and +20.
The parent verifier checks the Display table and template at 44bf5f.
The two error Display relocations resolve to 5caab50 and 1686ab0.
Their length-delimited slices at 94a328 and 478ea4 supply the test oracles.

## Evidence

- Change types: non-ui
- Proof of change: `src/node-runtime/src/gossip_config.rs` now distinguishes the initial probe from the second metadata read and propagates its failures as `InvalidConfigFln`. Previously the single cached probe produced a generic `Config` for both bad times. Reload behavior is unchanged.
- Test results: [offline.log](offline.log) records commands and versions. With only the new `src/node-runtime/tests/gossip_startup.rs` on the base, the regression failed (101). The patch passed it and all 18 tests in four suites on stable 1.97.1. The same malformed JSON reached the parser at seconds 0 and 4294967295. One nanosecond before the epoch and second 4294967296 yielded the two distinct target messages. Tests require a filesystem preserving these timestamps.
- Runtime logs: [offline.log](offline.log) retains raw test output from the Running lines onward. Build chatter and existing vendored anyhow and chrono warnings are omitted. Only reconstructed tests ran with synthetic files.

The inference assumes normal error formatting and stable file identity.
A removal between probes was not forced. The separate decoder file probe,
concurrent changes, full native panic behavior and machine-code identity
remain open. Next trace the decoder's missing-file route after a successful
timestamp read. No captured execution, network, byte masks or gate changes.

## Static replay

Run in Bash at the repository root. This reuses only the target checks
from the parent verifier. The disassembly drops symbol annotations.
FDE hashes identify evidence extents.

```bash
set -eo pipefail
bin=artifacts/node/115/hl-node
sha256sum "$bin"
PYTHONPATH=tools python3 -B research/work-items/RE-012-node115-gossip-mtime-precision/verify.py
python3 -B - <<'PY'
import runpy
v = runpy.run_path('research/work-items/RE-012-node115-gossip-startup-roots/verify.py')
im = v['load_image']()
print('selector', v['target'](im)['cases'])
for start in (0x5644fd0, 0x57d25e0, 0x15027d0, 0x5caab50, 0x1686ab0):
    _, end = im.exact_fde(start)
    print(hex(start), hex(end), v['digest'](v['read'](im, start, end-start)))
for slot, dest in [(0x64e0a10, 0x15027d0), (0x63f9698, 0x5caab50), (0x63f98f0, 0x1686ab0)]:
    assert im.relative()[slot] == dest
    print('RELATIVE', hex(slot), hex(dest))
for va, size in [(0x94a328, 40), (0x478ea4, 47), (0x44bf5f, 29)]:
    print(hex(va), v['read'](im, va, size))
PY
for range in 5645036:5645058 56450c3:56450ef 57d260d:57d265d 1502837:1502851 15028a6:15028c4 564530d:564532a 56453a1:56453df 5caab5b:5caab69 1686ab3:1686ac5; do
    objdump -dw -Mintel --start-address=0x${range%:*} --stop-address=0x${range#*:} "$bin" | sed -n '/^ [[:xdigit:]]\+:/ {s/ *<.*//;p;}'
done
```
