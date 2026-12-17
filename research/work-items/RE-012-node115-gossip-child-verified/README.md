# RE-012 — When does a registered gossip stream change the Peers response?

Component `node-runtime`. The sole target is Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit `043140db1f03cf49f10d462436a5f385ad28abb3` with local
changes. All addresses below are hexadecimal linked VAs. Ends are exclusive.

## Evidence

Change types: non-ui

Proof of change: [verification.rs](../../../src/node-runtime/src/gossip_rpc/child/verification.rs)
implements the registered child table, event writer and per-stream check.
[The registry](../../../src/node-runtime/src/connections.rs) takes and
releases claims alongside its stream timers. Its gossip_rpc method supplies
[the server](../../../src/node-runtime/src/gossip_rpc.rs) and the separate
[status writer](../../../src/node-runtime/src/gossip_rpc/child.rs) with a
shared read view. [The tests](../../../src/node-runtime/tests/gossip_verification.rs)
cover independent simultaneous streams, a missing peer, expiry, cloning
the offline registry, lock order, decoded replies and two real offline files.

Test results and runtime logs: [validation.txt](validation.txt) includes
commands, input digests, results, repeat comparison and repository checks.
[Raw cases](cases.tsv) are synthetic. No captured binaries were executed.
The client operates on the reconstruction in a temporary directory. No
public networking, private keys, user data or chain operations are involved.

## Startup observations

The [earlier listener trace](../RE-012-node115-gossip-listener-policy/)
establishes the two task constructors, selector and handler offsets.
The [child status trace](../RE-012-node115-gossip-child-status/) identifies
the Peers reader and polling log. There are two different shared handles
at the registered listener. The distinction matters for the file path.

* In both startup paths the call through 64e7430 to 5a62220 returns the
  child table in RDX at 5a6267c. 2aec0ff and 2cb771f save it at +1720.
  2aec794 and 2cb7db4 reload it. The first startup stores it at stack+a90,
  the second at stack+de0. Relative to their 6b8-byte copies starting at
  +3e8 and +738, both are offset 6a8. The composite 7f0-byte moves keep
  that offset. The final 6b8-byte copy to +1a0 puts the handle at +848.
* The two constructors 2ad4dc0 and 2ad5020 each allocate a separate
  38-byte object and a c8-byte writer. The latter constructor uses the
  byte 1 at 6050f0. Formatter 5b56320 selects six bytes at 93ed53
  (gossip) instead of the nine at 93eca8 (validator). The format at
  449e1c adds _connections. 5a70f30 supplies the node_logs prefix
  and the daily to hourly transition. 2ad517e returns this writer at
  +8. The two startup calls use output stack+c0. Its pair moves to
  +a58 or +da8 respectively and reaches startup+810 by the same copy
  chain. The writer resides at +818.
* At 2aed23e and 2cb885e the registered constructor gets +810 by
  address in RDI and the peer table from +848 in R8. It takes the
  writer from [RDI+8] to stack+48, then +128. Its payload starts at
  +80, so 2ad6560 sees the writer at +a8. The table goes to stack+158,
  hence payload+d8. The listener places that handle at +160. It keeps
  it in the checked path through stack+10 and stack+c0. The writer
  goes through 2ad6c5e, stack+20 and 2ad6d7c to the end of the
  148-byte task prefix. The handler reads +110 for the table and
  +148 for the writer. 2ad254a and 2ad2585 load them for the copies
  to +228 and +250. In the f10-byte payload starting at +190 their
  offsets are 98 and c0. After the outer 70-byte prefix and the move
  to +10a8 these are +11b0 and +11d8. The checked tick saves the
  address of +11b0 at +1280, reloads it into RDI at 2ad4340 and
  supplies the address of +11d8 in RDX at 2ad434d.

## Claims and checks

* 4fac710 takes the write lock, calls 4dccf20 and 4da6c80, and rejects
  counts of two or more. On a miss the ring initializes the count and
  flag to zero at 4da6cfb and 4da6d04. The tree receives both zeros in
  EDX and ECX at 4da6cd6. The successful claim increments only the
  count. The first verification before admission therefore does not
  establish the row flag.
* 4fb52e0 decrements an occupied row with a floor of zero. At most
  one previous connection goes through 4da86a0 for removal. A count of
  two leaves one connection with its existing flag. A missing key can
  still change the storage form. A miss in 4dccf20 at 64 ring rows
  enters 5155ec0, including 5b9f6f0, 4f3fd80 and 4cbd730, on either
  operation. The actual sorted sequence survives a missing release.
* [The unfold timer](../RE-008-lu-unfold-state-115/) supplies ten-second
  ticks. State +1250 is zeroed at 2acf3c7 and 2ad3394. For a ready tick,
  selector 4 bypasses the check. 2ad028b and 2ad42b3 poll 2ae0920
  with the original IP. Result 45 suspends. A completed result other
  than 44 branches to the failure report. A first 44 goes through
  64e7340 at 2ad032c or 2ad4354, then the counter at +1250 increments
  with saturation. Further successes on that stream skip the report.
  The two streams for one IP have independent counters.
* 4fac470 takes the writer lock first. 4e40010 reads UTC. 50e9340 emits
  the timestamp, the 27 bytes at 919921 and the tagged IPv4 through
  5a2ff40. 50e9585 hands the line to 14c37f0. 4fac4c9 releases the
  writer before 4fac4e1 acquires the peer table for lookup. The ring
  branch calls 57fafd0, checks the returned index and wraps by the
  physical capacity. A tree follows byte-swapped IPv4 keys. Both hits
  write byte 1 at value+8 at 4fac629. A miss still emits the report,
  without creating a row. 4fac7e0 checks membership independently of
  this flag. The same distinction is visible in the Peers response.

## Implementation and comparison

[flow.py](flow.py) enters each handler at a ready tick, stops before
select re-entry, suspension or error handling, and runs the claim,
release, membership, length, snapshot and response paths on the same
memory. Pointer labels are in [records.json](records.json), with FDE
hashes, raw caller blocks, relocations, compiler outputs and controls.
The code extends the earlier bounded evaluator locally for the six
signed byte extensions and the uncontended atomic operations. It
intercepts the verification future, destructor, clock, allocation,
copy/move, timestamp conversion, unescaped literals, buffer growth
and final I/O. There is no claim of executing every path of an entered
function. [check_listener.py](check_listener.py) contains the deterministic
input schedule, state checks and mutations.

The [Rust client](driver.rs) admits peers in reverse order, caps the
ordinary pool at 100, and observes the connection count, presence, check
counter, reply and actual hourly file. The two clients agree with the
instruction results on 1,392 cases containing 57,330 initial entries.
Both listener continuations were compared for each check. There were
464 report lines (39,294 bytes) and 404,402 reply bytes. The other
200 cases exercise five selector bytes and both continuations around zero and
u64 saturation with supplied outcomes. Of 27 one-site mutations, 25
changed an outcome and two failed a literal or reply-length check.

Two ThinLTO builds of [the entry probe](probe.rs) use the actual
RootNodeIp and PeerConnectionStatus. The reported matches use the
four-unit objects. Whole .eh_frame functions and complete Rust FUNC
sections are compared in [verify.py](verify.py). The two search symbols
share one body and their callers bind both aliases. The second body is
bound through the vacant entry insertion call. The records check
44 four-byte PC32, GOTPCREL and PLT32 fields, each with addend -4,
and reject independently toggled bits at all 3,209 byte positions.

| Target | Full bytes | Raw equal | Equal outside fields |
| --- | ---: | ---: | ---: |
| 57fafd0 VecDeque binary search | 373 | 373 | 373 |
| 4c42ed0 BTree recursive insertion | 2,836 | 2,660 | 2,660 |

[The two raw bodies](rebuilt.hex) add 3,209 rust-alloc dependency bytes.
There is no first-party credit here. The existing 4da86a0 removal
window is not counted again. The entry and default helpers still differ
in length (1,850 vs 992 and 258 vs 236). In the linked clients the 132
byte differences fall in the GNU build ID and the symbol string table.
The complete ELF, lock contention and cancellation remain unproved.

The listener still supplies a completed check for admission. The
periodic arm accepts an injected verifier, waits and clock. Its caller
owns stream teardown. The registry retains the offline per-IP timer
list and explicit release API. Registry copies take independent rows.
A standalone server may take a synthetic replacement snapshot. This
does not model simultaneous writes from external tools to a live table.
The next question is how the first request and second connection
determine the result of 2ae0920. No full-scope gate is requested.

## Reproduce

Run in the repository root with Rust 1.95.0. The locked allocator uses
the cache of [the error probe](../RE-012-node115-gossip-error-ownership/)
or an existing release directory in DEPS_DIR. The runtime is built
with a fresh Cargo home.

```sh
p=research/work-items/RE-012-node115-gossip-child-verified
d=work/runtime-gossip-115
for n in 68 69
do
    CARGO_BUILD_JOBS=3 TMPDIR=/dev/shm bash "$p/build.sh" "$d/build$n"
done
python3 -B "$p/verify.py" "$d"/build{68,69}
```

## Record correction

On main b120053efb the verifier stopped at `drift records.json`. All
compiled bodies, [rebuilt.hex](rebuilt.hex), [cases.tsv](cases.tsv)
and the replay totals were unchanged. Only names derived from crate
metadata differed: 11 legacy `17h…E` symbol hashes, the CGU hash in 13
anonymous data labels and one ThinLTO `.llvm.` suffix. On 4c7628a4f0,
the parent of a54ef8aa04, the same verifier stopped earlier at
`alias callers`. There, both callers' PLT32 fields named the same alias
of the merged 373-byte binary search. The check had required them to
name both aliases.

The verifier now selects each search body by length, name and one body
digest. Each caller field must resolve to a FUNC whose bytes and
relocation rows equal that body, whichever alias or copy LLVM emits.
Names are recorded without the legacy hash. Data operands are recorded
by their verified content, a btree Location or an assertion literal,
not by their anonymous labels. The extra helpers are keyed by sorted
hash-free names. With both pairs of builds the new verifier reproduces
the committed files exactly, while the previous one rejects both pairs.
In one build of each commit, [identity_controls.py](identity_controls.py)
rejects all 47 other FUNC bodies in the four probe objects as caller
targets. Three single-bit body changes and an altered relocation row
are rejected as well. Each pair of
clients is byte-identical, so no linked difference remains. See
[validation.txt](validation.txt).
