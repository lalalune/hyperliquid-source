# RE-012 #3927 · When does the NV worker report an exhausted search?

Linux x86-64 node #115, node-runtime, linked ELF VAs.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial base `6aab5d76a17fdc39c60c52d4732350a8430a121b`, refreshed to
`1b7c4cd91877344a9bf5a7543de8cdc89910b7dd` with unchanged component and
parent packet. This follows the failure edge of the search studied in
`2c49e4e4df492914bd2cd7a0dd9669427c4e2449`.

## Evidence

Change types: non-ui

Proof of change: [Selected bytes and traces](target.log) isolate the
warning between the retry timer and the next root draw. After failure
the worker clears selection at 0x5a859aa, optionally discovers peers
at 0x5a85a2c and can append at 0x5a8671f. Completion of the five-second
timer takes 0x5a86a77 back to 0x5a85306. The length test after shuffle
at 0x5a85316 skips the warning if any candidate remains. The empty path
passes the WARN template at 0x43460d and the initial-list message at
0x93ad58 through 0x5a85420. Both edges at 0x5a85458..0x5a85467 reach
the saved-slice refill at 0x5a852e0..0x5a85301. No second wait or tracker
read intervenes. The first entry at 0x5a84f70 shares the test.

The Rust worker exposes this point as an optional NvPeerIo callback.
The empty shuffle consumes no random word, so the worker can check
exhaustion directly before next_ip refills. Discovery returning only
false flags or failing leaves the warning possible. An eligible row
prevents it on that retry. A forced empty snapshot repeats the warning
without dialing or sleeping in the target trace. Startup validates roots.
Rust preserves the existing EmptySnapshot limit after one warning.

Test results: [Fixture blocker](fixture.log) shows zero worker tests on
the base. Linking the dormant module required the current bootstrap and
verifier helpers and root_ips() for the typed addresses. The original
schedules then passed but omitted the warning. [Before](before.log)
uses the new assertions on base code without the test callback.
[Early](early.log) moves the patched worker's entire is_exhausted block
immediately before sleep instead. Both miss the expected sequence.
[After](after.log) passes both worker tests, five candidate controls
and one reload control. Logs include exact commands and source hashes.
Build warnings on stderr are omitted.

Runtime logs: [trace.py](trace.py) extends the [parent interpreter](../search.py)
at the call site, checking the template, third argument, empty length
and following refill. [Positions](positions.log) are zero-based warning
indices in the augmented event stream, one token per parent schedule,
with a dash for none. Removing them reproduces every original sequence.
112 warnings occurred across 70 of 404 schedules. The controls redirect
the message by one byte in interpreter memory and stop the synthetic
empty case at its third refill. The parent prints its last step on both
intentional stops.

## Reproduce

Run from the repository root after make fde-index. Use the Cargo commands
in after.log with work/w7 created. Static commands follow. Trailing display
padding from objdump was stripped.

```bash
mkdir -p work/w7
b=artifacts/node/115/hl-node
d=research/work-items/RE-012-node115-gossip-nv-worker/exhausted-retry
sha256sum "$b"
objdump --version | head -1
python3 -V
python3 -c 'import capstone; print("capstone",capstone.__version__)'
grep -E '^0x(5a82670|5646050|57bb960)\b' work/index/node-115-fde.tsv
objdump -R "$b" | grep '00000000064e0ae8 '
objdump -wd -Mintel --start-address=0x5a82670 --stop-address=0x5a89535 "$b" |
  sed -nE '/ 5a84f70:/p; / 5a852e0:/,/ 5a85316:/p; / 5a853ae:/,/ 5a853bd:/p;
  / 5a853fb:/,/ 5a85420:/p; / 5a85452:/,/ 5a85467:/p; / 5a854e2:/p;
  / 5a859aa:| 5a859be:| 5a859c5:| 5a85a2c:| 5a85d2a:| 5a8671f:/p;
  / 5a86a00:| 5a86a25:| 5a86a2c:| 5a86a77:| 5a86a8c:/p'
objdump -s --start-address=0x43460d --stop-address=0x434624 "$b"
objdump -s --start-address=0x93ad58 --stop-address=0x93ad97 "$b"
python3 -B "$d/trace.py" --controls
python3 -B "$d/trace.py" >work/w7/positions
cmp "$d/positions.log" work/w7/positions
```

The parent hooks model I/O, RNG state and timer readiness. No sockets,
captured execution, native logger output, pinned 1.95.0 build, byte
comparison or gate change. The callback defaults to silence. What
output handling follows the indirect call through 0x64e0ae8?
