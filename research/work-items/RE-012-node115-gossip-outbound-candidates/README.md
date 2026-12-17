# RE-012 — How does an NV stream search reuse roots and discover new peers?

Component `node-runtime`, Linux x86-64 node #115, 105,896,032 bytes,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
Addresses below are hexadecimal linked virtual addresses.

## Evidence

Change types: non-ui

Proof of change: [records.json](records.json) records the FDEs, offsets,
hashes, selected raw instructions, data and branch references, source
locations, jump entries, relocation slots, sample traces and independently
compiled constructor. [NvStreamCandidates](../../../src/node-runtime/src/peer_sync/candidates.rs)
implements a single attempt. Its attempt_live adapter exchanges the two greetings on a supplied framed stream. [query_peers](../../../src/node-runtime/src/peer_sync.rs)
allows the failed candidate's reply to reach the search before the bounded
loopback table applies its own policy. Tests cover [selection and loopback](../../../src/node-runtime/tests/gossip_candidates.rs)
and [reload timing](../../../src/node-runtime/tests/gossip_live_reload.rs).

Test results and runtime logs: [validation.txt](validation.txt) contains
the release object hashes, selected source test output and the result of the
static verifier. The captured artifact was read as data. Only rebuilt code
ran, with synthetic records, temporary files and local IPv4 loopback sockets.
No public peers, chain, keys, hosted CI or containers were used.

## Observations and interpretation

* The [earlier tracker](../RE-012-node115-gossip-override-cadence/) has a
  second caller. At 5a8511a the tag at +10 selects the file update through
  5a84ae9 or the fixed snapshot. The reader uses +20 under the lock or +18
  on the fixed path. The 5656a20 Debug field order binds roots at +10 and
  the three bytes at +40, +41, +42 to try_new_peers, split_client_blocks,
  chain. The separate 5a84c65..5a84ea9 copies retain those fields. No
  second tracker poll occurs on the queue refill path.
* 5a84eb0..5a84f40 initializes the two stored greeting bytes to zero and
  the split flag. The error formatter 5aa85a0 invoked through 5a858aa
  identifies TcpGreeting and field names. TcpId::Live has no extra stored
  tag. The connector at 5a856d1 receives the chain and both bytes at
  +1e..+20. Its 939598 entry zero leads to 5a64af3. The 5.0 versus 60.0
  selection here is independent of the failed-attempt delay below.
* The initial deque contains the unfiltered four-byte root words. 5646050
  visits i from len-1 through 1. 5a8a350 receives 0..=i. On ordinary finite
  spans the BSR/NOT/shift/decrement sequence computes the largest accepted
  low product. A MUL supplies both halves. JAE at 5a8a3ea accepts the high
  half if the low half is at most that bound. With a rejection the helper
  draws again. The tests include equality just outside the bound for spans
  2 and 3. The two VecDeque Locations at 64b0d08 and 64b0d20, wrap-aware
  indexing and four-byte swaps establish the layout for this operation.
  5a854b2 advances the circular head, decrements length and selects the old
  head. An empty queue branches via 5a85458 to reset the head and append
  the snapshot's original list via 57bb960. Each attempt shuffles again.
* Connector result 4 suspends, 3 follows the error branch. 5a85c06..5a85c22
  compares the predicate result==2 against the requested state bit. Mismatch
  reports gossip_config.rs:228:21 and joins failure after cleanup. On failure
  5a859be gates discovery. Request word 1 goes to 5a6a640. Ready tag 44
  and result 4 select the Peers set. Another result constructs the 30-byte
  message at 93af0c and enters the error path. 5a866e9 calls the same
  flag selector as the [other queue consumer](../RE-012-node115-peer-response-queue/).
  Both flat and tree paths retain true rows after [normalization](../RE-012-node115-peers-response-set/).
  5a8671f appends those keys to the remaining queue. No reserved-peer
  check, capacity clip or cross-response deduplication intervenes. The
  existing PeerEntry field name is_validator is only used as the wire flag.
  This proves no validator identity.
* Failure, including a failed lookup, reaches 5a869dd. The wait at
  5a86a25 uses 5.0 seconds, with the initial conversion at 5a2f787 and
  base/src/lu.rs:75:5. Completion jumps to shuffle at 5a86a77.

## Live handshake

The [live verifier](live.py) projects five copies of the state bit starting
at +1b7, through an extra 70-byte prefix, to +c0f, then +c08. The same byte
used at 5a66887 for the TcpGreeting controls the conditional move at 5a66b70.
The live cap is 1,000. The state-request arm selects 4,000,000,000. The
value at +c68 becomes +20 in 5ab4390, then +28. The unsigned frame test
5ab4bfe accepts equality and 5ab57c1 forwards the limit for decompression.
The bincode limit comes through +c40, RCX, 5860cd0, 4e483d0 and R8 at
4e484a1. The direct live route reaches 5821aa0. This is distinct from the
existing offline fixture that exchanges AbciStreamGreeting in both directions.

Decoder table 935bfc has six signed displacements. A successful tag 0
stores a nonnegative capacity. Tags 1 through 5 store 2^63 plus tag minus
one. 2^63 + 5 denotes an error and follows 5a66d55 separately. For a
ready greeting, 5a67491..5a675a4 copies the first qword through +1a68 on
the stack and +c0 in the future to +168. The add, increment, arithmetic
shift and mask at 5a675ab..5a675bf recover the index for 939668.
The live branch follows the false state bit held in R12B. The static
check resolves each error byte back through the subtraction at 564a721
and the independent NodeError Debug table at 9287d4.

| Wire tag | Connector case | Result for send_abci=false |
| --- | --- | --- |
| 0 | 5a675dd | 5a67801 to 5a67a9d, 37 PeerInconsistentGreeting |
| 1 | 5a67bb8 | 37 PeerInconsistentGreeting |
| 2 | 5a67abb | 36 PeerNoQuorumL1Hash |
| 3 | 5a67ac5 | 5a67acd falls through and retains the connected stream |
| 4 | 5a67ab1 | 33 PeerFull |
| 5 | 5a67bbf | 35 PeerRateLimit |

The Rust loopback control supplies independent raw wire bodies, checks all
six actions, reads a second frame on success and covers malformed prefixes
and the 1,000/1,001 boundary. Local I/O and decoding errors surface as Gossip
after one exchange. Native transport retries and timeout scheduling remain
outside this check. This path never asks for or applies state.

## Reproduce

From the repository root on Linux x86-64 with Python 3.14.10, Capstone
5.0.7 and rustc 1.95.0, use the locked manifests and separate target dirs.

```sh
d=work/runtime-gossip-115
p=research/work-items/RE-012-node115-gossip-outbound-candidates
export CARGO_BUILD_JOBS=2 TMPDIR=/dev/shm
for n in 5 6; do
  CARGO_TARGET_DIR="$PWD/$d/build$n" CARGO_PROFILE_RELEASE_PANIC=abort \
    cargo +1.95.0 rustc --offline --locked --manifest-path src/node-runtime/Cargo.toml \
      --lib --release -- --emit=obj
done
python3 -B "$p/verify.py" "$d"/build{5,6}/release/deps/node_runtime-a688*.o
export CARGO_TARGET_DIR="$PWD/$d/target"
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml \
  --lib --test cli_and_workspace --test gossip_override --test e2e_node_runtime
```

Use the current pair of node_runtime objects if crate disambiguators differ.
The verifier decodes all 23 containing or referenced FDEs, retains 1,630
instructions, checks 114 operands, four relocation slots, five initial
signed jump entries, five sample traces and 242 single-byte changes to
pinned instructions. It compares the 234-byte source constructor and
relocations between builds. The native setup is inline within the future.
There is no comparable standalone native extent, normalization, byte credit
or progress gate change. Neither helper closure nor whole-ELF identity was
established.

The source returns None for an empty snapshot so an offline caller can
observe a search with no candidate. Native code retries an empty list.
The supplied callbacks own randomness, dialing and scheduling. The generic
attempt interface also delegates handshake validation. A failure exposes the delay to the caller.
Native TLS seeding, locks, logging, timer wakeups, task cancellation and
public peer interoperation remain open. Which admission failures enqueue
these rejection responses on the listener, and which simply drop the stream?
