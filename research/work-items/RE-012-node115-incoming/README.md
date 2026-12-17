# RE-012 | Which accept failures wait, and which ports reach accounting?

Component `transport`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `043140db1f03cf49f10d462436a5f385ad28abb3`. This packet
connects two specific async accept loops with the [bind and delay path](../RE-012-node115-listener-retry/README.md)
and the [framed stream](../RE-012-node115-tcp-stream-polls/README.md).
It excludes other uses of accept4, server startup and application handlers.
The target was read statically. The Rust tests use synthetic futures and an
ephemeral IPv4 loopback connection. The comparison build only takes addresses
of compiled functions.

## Observation

The [records](records.json) contain full target FDE bytes, 38 calls including
imports and relative slots, 12 source coordinates, six conditional transfers
and 12 signed dispatch tables. All PCs are virtual addresses. Direct calls at
`0x2ad5dfd` and `0x2ad69dd` reach the first poll. Nine calls in `0x2cde180`
reach the second. The saved tables bind the normal, panic and resume targets
to the enclosing FDE. Locations in both polls include
`net_utils/src/tcp/tcp_listener.rs` 17:67, Tokio listener 162:71 and stream
164:18. The comparison uses both full callers, including their outer states.

| Operation | First poll | Second poll |
| --- | --- | --- |
| Poll extent | 0x2afae20..0x2afbc22 | 0x2cc02d0..0x2cc111b |
| Main dispatch | 0x604394 | 0x60bc80 |
| Mio accept call | 0x2afb455 | 0x2cc0958 |
| WouldBlock continuation | 0x2afb5ea | 0x2cc0af0 |
| Register and close on failure | 0x2afb526 / 0x2afb545 | 0x2cc0a29 / 0x2cc0a48 |
| Address family test | 0x2afb594 | 0x2cc0a9a |
| Drop callback and conditional close | 0x2afb5b7 / 0x2afb5c5 | 0x2cc0abd / 0x2cc0acb |
| I/O error conversion | 0x2afb6bb | 0x2cc0baf |
| Stream constructor call | 0x2afb7c7 | 0x2cc0cbb |
| Error tag test | 0x2afb740 | 0x2cc0c34 |
| One-second immediate | 0x2afb0d4 | 0x2cc0581 |
| Delay call | 0x2afb0fe | 0x2cc05ab |
| Error release after delay | 0x2afb163 | 0x2cc0610 |

The [prior accept4 study](../RE-012-accept4-source-115/PROOF.md) establishes
the address layout and errno variants. The packed OS error compares its high
word with 11. Equality falls through to readiness handling. A registration
error takes the close route before conversion. The success branch tests the
address tag after registration. IPv6, including an IPv4-mapped IPv6 address
if supplied with that tag, constructs the nine-byte `ip not v4` error.
The drop callback runs before the descriptor is reloaded and conditionally
closed. Both address and I/O failures reach the result tag 2 branch.

The error is stored at +0xd0 or +0xf0 through the delay. If pending, the
caller writes the pending result 2 and sets its own resume tag to 4. That
entry returns to the existing delay poll at `0x2afb0ec` or `0x2cc0599`.
Completion releases the retained error by virtual call and re-enters accept.
An accept waiting on readiness uses the other resume route, tag 3. The
one-second wait therefore belongs outside Tokio's readiness loop.

For IPv4, the peer IP goes to EDX. A separate listener pointer at +0xd8 or
+0xf8 supplies the port via DWORD [pointer+0x20] in ECX. Both calls resolve
slot `0x64e7540` to `0x4784d00`. The constructor stores the port's low word
at stream +0x90. The caller separately saves the peer address and port,
then copies 0xb8 bytes on the ready path. See the [3999 provenance](../RE-012-tcp-context-port-115/ROUTE-MAP.md)
for the first route. The external source of the second record remains open.

## Implementation and controls

[Listener](../../../src/net-utils/src/tcp/incoming.rs) uses the
`async-tcp` option, retains the requested port through bind, and returns a
stream plus its peer address. Tokio owns registration, deregistration,
descriptor lifetimes and the WouldBlock loop. The reconstructed outer loop
reuses the measured delay path. [Tests](../../../src/net-utils/src/tcp/incoming/tests.rs)
distinguish a pending operation from a failure, verify error lifetime through
wait, retry and cancellation, and check disposal of synthetic IPv6 sockets
before waiting. The loopback test cancels a pending accept, accepts a peer
on the same listener, reads one eight-byte frame and checks that the traffic
counter changes under requested port zero. A different counter under the
kernel-selected local port stays unchanged.

[Replay](check.py) verifies all 52 table entries against expected destinations
and rejects a one-byte change in each. Six branch opcode and six displacement
mutations, three body changes and three changed import operands must fail.
The comparison checks source calls to Mio, registration, error conversion
and stream construction. The [source bytes](rebuilt.hex) are in report order
using decoded-byte offsets. For equal sizes only, compare every byte and
separately mask the four-byte object relocation fields. Bind the Mio operands
to accept4, __errno_location and close and check the other two matching
helpers against the stream packet's bindings. No masks or prefix credit are
applied to differing extents.

## Offline reproduction

Run from the repository root on Linux x86-64 with Python 3.14.10, Rust
1.95.0, cached locked crates and the authenticated ELF. The profile uses
ThinLTO, checked overflow, the default Rust linker and 32 codegen units for
net-utils as in the stream comparison. The two builds used distinct target
directories with cached dependencies. See [observed logs](validation.txt).
The GNU objdump 2.47 review used Intel syntax without raw instruction bytes
on the FDE ranges above. The replay reads the bytes directly.

```sh
set -eu
p=research/work-items/RE-012-node115-incoming
# The bind reconstruction changed the inlined timer. Use the current
# comparison below. The listen-bind packet also replays the original inputs.
for d in work/incoming-115-a work/incoming-115-b; do
  CARGO_TARGET_DIR="$d" RUSTFLAGS=-Csave-temps cargo +1.95.0 build \
    --manifest-path "$p/Cargo.toml" --release --offline --locked
  python3 -B "$p/../RE-012-node115-listen-bind/dependents.py" incoming "$d"
done
for options in '' '--all-features' '--release --all-features'; do
  cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml $options
done
python3 -B -m unittest discover -s tests -p 'test_*transport*115.py'
python3 -B -m unittest discover -s tests -p test_node115_retry_state.py
python3 -B -m unittest discover -s tests -p 'test_*accept4*115.py'
(cd "$p" && sha256sum -c MANIFEST.sha256)
```


See [the listener comparison](../RE-012-node115-listen-bind/README.md#earlier-comparisons)
for the original inputs, the changed poll and both offline replays.

## Results

| Target | #115 bytes | Rebuilt | Raw equal | Differences outside relocations |
| --- | ---: | ---: | ---: | --- |
| First accept loop | 3586 | 4560 | — | extent mismatch |
| Second accept loop | 3659 | 4560 | — | extent mismatch |
| Mio Unix accept | 260 | 260 | 248 | none |
| Tokio registration | 201 | 201 | 172 | offsets 17, 24 |
| Stream constructor | 279 | 279 | 243 | none |
| anyhow I/O conversion | 100 | 100 | 80 | none |

Both builds reproduced these comparisons. The Unix accept helper compiled
from Mio 1.2.5 differs in scope from the older 239-byte public wrapper in
the prior study. The existing dependency and stream entries retain their
own provenance. This packet adds no duplicate matches. The rebuilt accept
poll has a separate generic loop and inlines delay work. Exact state layout,
the second caller's additional fields, all readiness and unwind branches,
global runtime integration and code/data identity remain unresolved. No
gate is requested. The next question is which parent fields and suspended
states distinguish the two accept callers.
