# RE-012 — Time-lock decisions inside the node

Component `node-runtime`, Linux x86-64 node #115. The only executable
input is `artifacts/node/115/hl-node` with SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base commit `043140db1f03cf49f10d462436a5f385ad28abb3`. Addresses
are hexadecimal ELF VAs with exclusive ends. All findings concern
node code, including the checks it performs on the visor releases.

## Evidence

Change types: non-ui

Proof of change: [the monitor](../../../src/node-runtime/src/time_lock/monitor.rs)
adds a single pass and the repeating worker to the [startup state](../../../src/node-runtime/src/time_lock.rs).
[Integration tests](../../../src/node-runtime/tests/time_lock_monitor.rs)
cover persisted JSON, delayed acceptance, retry, corrupt local files,
a failed active write and two passes at the largest index.

Test results and runtime logs: [validation.txt](validation.txt) includes
the offline Rust runs, verification and remaining full-suite issues.
Only reconstructed code runs, with isolated files and synthetic transport.
No captured process, shell download, live configuration, network traffic,
signing, chain action or hosted CI was used.

## Observed data flow

[Startup](../RE-012-node115-time-lock-selection/) puts 5a35f50 in
descriptor slot 64b87f8. The worker spans 5a35f50..5a39623. The
following names describe its observed inputs and effects.

* The first call goes to 15880c0 with chain and staging object.
  5a360c0..5a36158 starts at the saturated successor of the saved
  index. It includes the returned upper bound. At the unsigned
  maximum the worker can request the same index again. The request
  carries tag 2 or 3 and the index at +8. 5a36176 calls 15a20a0.
  Failure stores a full qword 2 at 15a2c59 or 15a3374. 5a3617c
  tests the low dword. 5a361b0 passes the last saved index to
  15a12e0. Both failures converge at the same warning and stop
  collection for this pass.
* On success, 5a3631f..5a36362 copies the candidate's 32 bytes at
  +30, the current UTC date and time, a zero social flag and its
  +50 verification flag into the local record. 5a36408 calls
  50dee20, forwarding the [line 101 descriptor](../RE-001-node115-loc-call-5a36401/).
  The latter saves RCX in RBX, selects 51ae690 for JSON and passes
  the descriptor on in R8 at 50df028 to 15024a0. The write helper
  stages a temporary file and uses 1502da0 for the move. Only the
  successful path stores the new index at 5a36430. Both paths
  attempt cleanup through 1502b80 for the first temporary path
  and any second path. A save failure ends collection.
* At 5a36630 the worker independently builds a URL using the
  configured override or the four-entry pointer and length tables
  at 64bb230 and 457900. 1778c60 formats the chain for the first
  target. The second uses the literal at 93adbf. The two monitoring
  destinations start at 93ae2a and 93ae42. 1535930 prepares the
  request. 1561970 receives the three doubles at 466aa8. A successful
  wait leads to a raw file read. 5a373a4..5a373ef uses a 136-byte
  rate, domain 1 and a 32-byte output through 5cda910 and 5cdad40
  with permutation 5cda380. This is Keccak-256.
* The worker samples the time once for this check. In ascending
  numeric order, indices strictly below the saved active index are
  skipped. A failed load warns and advances. Both 16-byte halves
  must match the active digest at 5a37c91..5a37cb3. The **first**
  matching record decides. A quorum flag at +2d succeeds immediately.
  Otherwise 5a3825a adds 259200 seconds via 162a9a0 and 16290d0,
  with the maximum representable timestamp as the overflow fallback.
  An earlier clock rejects the record. At equality or later, +2c
  must be true. Neither rejection searches for a later matching file.
* 5a3832a..5a3864c samples a new timestamp for the success message,
  before writing decimal text to the active file at 5a387e5.
  Failure warns with both indices. Only 5a38a4e advances the second
  counter. Saving even an unchanged active index is observable.
* At 5a36a9a a fresh scan covers all local indices, including older
  ones skipped by the active check. Read errors and both flags false
  contribute to a sorted issue map. Repeated numeric keys replace
  the previous message. A nonempty result produces one aggregate
  warning. The worker then sleeps for 600 seconds and returns to
  the first request, including after a failed download.

## JSON record

51ae690 emits the four keys at 91f9b7..91f9eb in order with two-space
indentation. 57a6f10 writes the T separator for the calendar time.
4e1c140 supplies a 66-byte buffer to 2eabb50 with zero trimming
disabled. 51ae7f0 and 51ae816 bind the two booleans at +2c and
+2d respectively. 50dcaa0 calls 5258aa0, which checks for trailing
data after 526b810. The object and sequence paths require the
first three fields. An absent fourth field becomes false at 526c03a
or 526c28f. The 32-byte destination is initially zero. 4ef71b0
removes an optional lowercase 0x and checks exactly 64 input bytes.
2eabce0 consumes mixed-case hex and skips space, tab, CR and LF
within that width. Only complete pairs are stored. The caller checks
the error tag and uses the buffer without enforcing a second length.

## Replay

Run from the repository root with two fresh relative output paths.

```sh
p=research/work-items/RE-012-node115-time-lock-monitor
bash "$p/build.sh" build84
bash "$p/build.sh" build85
python3 -B "$p/verify.py" work/runtime-gossip-115/build{84,85}
```

[Cases](cases.tsv) encode chain, target, previous last and active
indices, latest response, candidate quorum flag, fault, base URL
override and local name/code pairs. A dash omits an input. Faults
F, V and S carry an index for request, verification or save failure.
P, U, R and W exercise preparation, download, read and active write
failures. Code 255 means invalid JSON. Bits 0 and 1 select social
and quorum flags, bit 2 changes the last hash byte and higher bits
select one of six seen times in [the driver](driver.rs).

[Static target results](target.tsv) and [Rust results](rust.tsv)
contain the final counters and ordered events. L queries latest,
C requests a candidate, S attempts a record write, D cleans up,
B requests the active bytes, G logs success, A attempts the active
write and I lists issues (x load failure, u unverified). Lowercase
events identify warning classes, including t for insufficient time
and n for missing social verification.

All 647 rows agree in both builds, including 383 attempted active
writes. [The verifier](verify.py) distinguishes 23 edits to reached
instruction bytes. [Records](records.json) retain the changed results,
locations, FDE hashes and visited instructions. An early comparison
had eight differences because the fixture wrote one byte for the
failed request tag. The complete store and load widths are now checked.

## Limits

[Static evaluation](monitor.py) follows selected instructions through
a complete pass up to the next request, including the actual empty-input
sponge and calendar operations. It covers 1,556 instruction addresses
or 9,002 bytes of the worker's 14,035-byte FDE. These are visits,
not a rebuilt byte comparison. The analysis supplies initialized globals,
allocation and formatting services, request and verification responses,
clock and sleep results, file and directory outcomes, decoded records,
map operations and output sinks. It uses the [prior listing proof](../RE-012-node115-time-lock-selection/)
for canonical numeric order. The Rust comparison performs real local
enumeration, JSON reads and writes. It compares warning categories,
indices and ordering. The logger prefix, exact error text, exceptional
exits, retries within transport, candidate authenticity, native scheduler,
temporary-file publication and live startup integration remain outside
the comparison. No full-component acceptance or identity gate changes.
