# RE-005 #3917 bridge withdrawal hash separation after reassignment

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at source base c3bf8e689e5ae4b9d898ac53109ba8c9eaedb378.

## Reproduce

From repository root, using the RE-011 withdrawal and deposit vote fixtures,
tools/x86_115.py and src/bridge/Cargo.lock. Static interpretation only.
Python and Rust versions and locked offline commands are in trace.log.

~~~sh
q=research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-hash-lanes
python3 -B "$q/replay.py" | diff - "$q/trace.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

Change types: non-ui

Proof of change: withdrawal-reassignment used one uniform value.
src/bridge/tests/withdrawal_hash_lanes.rs now pairs 00..1f with a
second value differing in the high bit of just one byte. Each position
is isolated in turn. A is the larger hash for odd positions. Three keys
have equal power. Vote 1A, 2B, exchange signer assignments 1 and 2,
then vote 1B, 1A, 3B, 3A. The repeated B key leaves B unchanged.
Both sets retain key 82 hex, then key 83 votes B without deciding.
Only A reaches three keys. Both sets disappear on that decision.

Runtime logs: trace.log records ELF VA FDE bounds, visited bytes,
position, zero-based step and hex projection. 0x44d7df5 calls
0x3f0eb10 which calls 0x368c5b0 at 0x3f0eb42. After the active
result (three bytes plus 32 on decision), rows give pending and
tracker counts, then each tracker entry's value count and ordered
hashes with voter counts and full keys, then finished count and times.
Counts are single bytes. Native ring order is preserved.

Test results: 192 transitions, 24512/24512 projected bytes per profile.
No masking within the projection. In interpreter memory only, changing
0x44d7e1a from 78 to 68 duplicates the low request key half at
0x44d7e16. The first removal (0x44d7e54) misses, the second reloads
the intact key at 0x44d7e73 and succeeds (0x44d7ea4), and 0x44d7edd
inserts the corrupted key. The independent hash loads at 0x44d7ee2
and 0x44d7ee6 still return A. The control checks both stored keys.

These synthetic snapshot replacements establish logical behavior for
the flat cases only. No native allocation, signature, ledger, whole
function identity, window registration or gate claim. Next compare the
voter clone before its disposal by 0x3f0eb10.
