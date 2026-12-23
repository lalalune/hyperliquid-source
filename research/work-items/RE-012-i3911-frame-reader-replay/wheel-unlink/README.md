# RE-012 #3911 transport | Which wheel slot loses a suspended body timer?

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at e66ccedd06fa80b5c665cb612f559526072214f3. Only this packet changes.

## Observations and reconstruction

The preceding registered-drop packet covered the all-ones list key.
Here wheel.py follows 0x5a462f0 from the same Pending compressed RPC
body through 0x5a52490 and 0x5ceafd0 with a finite key at entry +32.
See ../registered-drop/static.log for those ELF VAs. The XOR at 0x5ceb032
uses the driver tick, then OR 63, unsigned cap 0xffffffffe, reverse bit
scan, XOR 1, multiply by 43 and shift by eight. The call at 0x5ceb06e
passes driver[+88] plus level times 1040 and entry +16. The replay
records both actual arguments before interpreting the callee. Its full
214-byte FDE digest matches node115-ovf-vendor-5ce29a0 without masks.
This identifies the existing window, without selecting a dependency version.

run.log retains that disassembly. Level at +1024 determines a six-bit
slice of the absolute key. Slot stride is 16. The target splices links,
updates endpoints, clears removed links and XORs the bit at +1032 only
on the empty path. model.rs independently uses powers of 64, a vector
and removal by identity. The Python fixture seeds the predicted slot,
leaves other slots zero and observes the selected level and resulting
links. It also checks the lock, deadline, two reference decrements and
one waker callback. The adjacent set bit is a preservation marker.

## Reproduce from repository root

```sh
set -eo pipefail
q=research/work-items/RE-012-i3911-frame-reader-replay/wheel-unlink
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/run.sh" | diff - "$q/run.log"
```

Versions and target hash in run.log. Standalone Rust test model, no
dependencies or Cargo changes. Only this model runs natively. Rebuild
and replay compare text, without claiming compiler byte identity.

## Results and limitations

78/78 rows matched. Columns are driver tick, key, neighbor mask (1 left,
2 right), initial occupancy, observed level, six links and final bitmap.
Links encode head, tail, left.next, right.prev, removed.prev, removed.next
with X removed node, L/R neighbors and dash null. 72 boundary rows span
four shapes around powers 64^1 through 64^6. Five probe nonzero driver
ticks or a near-maximum key. The last deliberately clears initial occupancy
and observes it toggle on. Large keys are synthetic arithmetic probes.

Three interpreter-only mutations leave occupancy set, leave a stale
neighbor or select level zero incorrectly. Multiplier 42 was initially
indistinguishable at key 64 (7 times 42 still exceeds 255). Key 128
distinguishes it. No captured execution, live timer scheduling, panic paths,
contention, full runtime equivalence, new registration or gate claimed.
Next compare how the poll actually installs an entry before suspension.
