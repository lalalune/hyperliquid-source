# RE-012 #3927 · The synchronous gossip reply

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `289d42beebe64ece83bb22b4fec5e071d30f859b`. Offline only.

Does an independent Rust handler agree with the decision, lock order and
exception cleanup between request decoding and reply encoding? Yes on the
958 cases here. The machine code and unwind tables differ.

## Scope and observations

The [request task](../RE-009-i3910-storage-dec25-gossip-rpc/) calls through
slot `0x64ebfb0` at `0x5a61539`. The slot resolves to the entire reply FDE
`0x5a5dbc0..0x5a5e281`. The [integrated Rust responder](../RE-012-node115-gossip-rpc-dispatch/)
includes wire encoding and measured 3,678 bytes in that comparison. This
[probe](model.rs) ends at the in-memory reply, as the caller requires.
Its cache rows and parent layouts come from the
[client cache reconstruction](../RE-012-node115-client-cache-map/).
The member names and types are inferred. Unobserved fields remain opaque.

* Peer requests pass context +8 to `0x4fac310`. Status requests copy
  48 bytes from the cache under its lock. Block requests consult the
  membership helper even for localhost. An unknown 127.0.0.2 fails the
  check that permits 127.0.0.1. The three private networks pass.
* For admitted spans of 1 to 100 rounds, the handler locks the counter
  before reading the clock. It calls `0x5617370` with the reset flag,
  the literal `reset_counters` and the two values 0.01 and 0.05, even
  if the bucket stayed unchanged. Older timestamps leave the epoch in
  place. It then passes an IPv4 key, inclusive count and 10,000 to
  `0x59db3a0`. Only a false result leads to the cache lock, after
  releasing the counter. Rate rejection wins over an empty cache.
* The [earlier ring comparison](../RE-012-node115-gossip-cache-range/)
  left tree and slow lock cases open. In a tree, the handler follows
  the first child and the child indexed by the node length separately.
  A missing root or an empty extreme leaf selects code 4. Otherwise the
  first block pointer and last key feed the same checks as a deque.
  Relative to the block Arc base the selected parent round is at +0x60,
  +0x58 or +0xe8. Start equal to that round selects code 5 even when the
  upper bound also fails. End equal to the last key is allowed.
* The range helper receives the map and two bounds with a zero exhausted
  flag. The collector receives all 56 bytes returned by the range helper.
  Both calls hold the cache lock. Injected failures at either site release
  that lock. Clock, reset and charge failures release the counter lock.
  In each frame a second exception during slow unlock leads to the
  panic-in-cleanup call. The interpreter stops before abort or resume.

## Comparison limits

[compiler.py](compiler.py) stages the previous locked offline graph in a
temporary directory, mirrors its last accessor for first, and replaces
the unrelated map users with this module. Rust 1.95.0, one node codegen
unit, release overflow checks and no cross-crate LTO. Only the reply
enters the comparison. The six local delegates preserve call boundaries.
The clock, helper internals, contention and unwinder are scripted.

| Measurement | #115 | Rust probe |
| --- | ---: | ---: |
| Bytes | 1,729 | 1,738 |
| Instructions | 410 | 410 |
| Reached by normal cases | 388 | 388 |
| Additional instructions reached by fault cases | 22 | 22 |
| Call and data references | 19 | 19 |

Only 317 raw byte offsets match over the shorter length. No masks.
[records.json](records.json) stores both normalized unwind records,
compiler bytes, references, placed probe and all 30 failure traces.
The verifier checks the multiset of kind and destination, including
both constants, dynamic slots and resume import. It places the compiler
object at 0x8000000 with S − 4 − P for each initially zero rel32.
The function sizes, stack adjustments, branch layouts and LSDA ranges
differ. No byte window, ownership credit or gate change.

[cases.jsonl](cases.jsonl) records 232 inputs under four combinations
of simulated acquisition and release contention. The verifier compares
active return fields, lock and call traces, and final epoch. Unused
error payload words are unspecified. Clock flags are synthetic. The tree
fixtures materialize only paths read by the function. Depths 7, 8 and 9
exercise the unrolled loops without claiming those trees occur in a
live cache. Empty extreme leaves test defensive branches. Each simulated
exception uses the corresponding function's own call-site table.
Reaching every instruction does not establish every path, real scheduling,
helper behavior, encoding, or an independently linked node.

## Evidence

Change types: non-ui

Proof of change: Run `python3 -B research/work-items/RE-012-i3927-rpc-reply/verify.py`
from the root to compile and compare both functions with the saved records.
Use `--write` to regenerate the two local records. The
[tests](../../../tests/test_node_runtime_rpc_reply_115.py) alter six
target instructions in memory and remove one cleanup region.

Test results: 39 focused tests, catalogue check and inventory reproduction
passed. The combined command stops at another component's pre-existing
`src/evm-rpc/src/handlers.rs` digest mismatch before the full test suite.

Runtime logs: [Offline output and commands](offline.log). No captured
binary was run. The repository instruction interpreter reads the two
bodies as data with synthetic state and external calls.
