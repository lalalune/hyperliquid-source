# RE-012 | When does the #115 outbound client keep, discard or replace a socket?

Component `transport`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `043140db1f03cf49f10d462436a5f385ad28abb3` with the uncommitted
[client](../../../src/net-utils/src/tcp/client.rs), [tests](../../../src/net-utils/src/tcp/client/tests.rs)
and feature selection in `src/net-utils/{Cargo.toml,src/tcp.rs}`. Scope covers
the socket connector, client replacement and frame operations, one RPC
exchange and the send decision for a single queued item. No captured program
ran. Tests use synthetic times and ephemeral loopback peers.

## Observed control flow

All addresses are ELF virtual addresses. [The replay](check.py) checks 58
direct, relative-slot and imported calls, 15 signed dispatch tables with 63
destinations, 16 branches and five net_utils coordinates. [Raw records](records.json)
include full target FDEs for compared functions, plus selected caller spans.
The connector has three direct callers at `0x5a664eb`, `0x5a6b1cf` and
`0x5ab2a85`. The last belongs to the client connect poll. Both the RPC and
queued sender reach the same two client polls.

| Transition | #115 evidence |
| --- | --- |
| Open and register | `0x5ab3f17` reaches Mio via slot `0x64e7788`. Registration at `0x5ab3f74` can fail and close at `0x5ab3f8d`. |
| Complete the connection | Readiness at `0x5ab3fd5`, getsockopt at `0x5ab4026`, errno at `0x5ab406a`. The error tag at `0x5ab411a` reaches I/O conversion before the family test. |
| Reject a successful IPv6 socket | `0x5ab414d` reads the saved address tag at +0x20. The nonzero path builds `ip not v4` at `0x5ab415f`, drops PollEvented, conditionally closes, then drops registration. |
| Install IPv4 accounting | `0x5ab4192` and `0x5ab41b3` load address and port from +0x22 and +0x26. Slot `0x64e7540` reaches the [stream constructor](../RE-012-node115-tcp-stream-polls/README.md) at `0x4784d00`. |
| Poll the client | At `0x5ab2a92` tag 3 checks the timer. The unsigned branch at `0x5ab2bf9` skips replacement for error. For success, `0x5ab2c18` skips drop only for empty tag 2 and `0x5ab2c26` installs the 0x98-byte stream. |
| Write a frame | `0x5ab2eee` rejects empty tag 2. The zero flag at `0x5ab3406` reaches `0x5ab354b`, which clears the chunk-timeout tag. Its unused payload is 60.0. The test at `0x5ab6a6c` selects the 20.0 constant at `0x459b70`. Timeout and write error converge at the option drop and empty store at `0x5ab3653..0x5ab365f`. |

The connector references `tcp_stream.rs` 33:60. The client references
`tcp_client.rs` 25:70, 45:84, 50:115 and 55:13. The stream fills the first
0x98 bytes of the client. Its description and socket address start at +0x98
and +0xb0. Release assertions also check the 0xd0 client size and the
following per-peer fields. The Rust names are inferred.

The three timeout labels and `lu::timeout` template are checked at their
use sites. The disconnected branch binds `TcpClient not connected` to
`self.desc` at `0x5ab2f5e`. Its [description adapter](../RE-009-node115-abci-evm-filter-identity/README.md)
at `0x5829ea0` dispatches through the [limited writer](../RE-001-node115-foundation-bucket-timestamp/README.md)
at `0x14cd3b0` and formats a quoted string via `0x4f0d8d0`. The 10,000-byte
budget emits `[...]` even on exact exhaustion. The client currently renders
the quoted string before truncating at a UTF-8 boundary. The resulting text
is tested, but temporary memory use differs from the streaming writer.

### RPC and queued writes

The exchange in `0x59f73d0` uses two seconds to connect at `0x59f7c3b`
and two seconds to write at `0x59f7ea5`. Encoding at `0x59f7e11` precedes the
write. The read uses a 40,000,000-byte limit, a six-second outer deadline
and a false header-timer flag. The call at `0x59f8520` receives the frame.
Decoding at `0x59f8f34` runs after this deadline. Failure rejoins the read
error path at `0x59f871a`. The comparison against 0x8000000000000001 and
subsequent drop and empty store at `0x59f874e..0x59f8769` invalidate the
socket. The implementation takes codec callbacks. It leaves task ownership,
the enclosing deadline and application error types to its caller.

The worker at `0x5a7f6f0` places this client at +0x68. The two [age gates](../RE-001-node115-consensus-outbound-age-gates/README.md)
compare elapsed seconds to 5.0. Exactly five seconds is allowed. A previous
failure at +0x138 suppresses a new dial while its age is below 2.0. A fresh
attempt at `0x5a7fbd6` records its start before the two-second dial. Success
after a failure or earlier connection installs that start at +0x148, clears
the failure timestamp and resets the drop count. Initial success leaves the
cutoff absent. After the second age check, `0x5a7fda0..0x5a7fdd8` compares
queued seconds and nanoseconds against the cutoff, admitting equality. A
write at `0x5a7fe1a` uses 20 seconds. Failure samples the clock before
releasing the error and consumes the item. Both rejection paths saturate
the counter at +0x160. `Outbound::send` handles a dequeued item. Receiver
ownership, worker lifecycle and logging remain open.

## Reproduction

The commands below describe the original client revision. For the same
comparison in the updated checkout use the
[isolated build with the pinned client](../RE-012-node115-client-deadlines/README.md#earlier-client-and-channel-comparisons).

Run in the repository root with the authenticated artifact and cached locked
crates. Tests used Python 3.14.10, GNU objdump 2.47, Rust 1.95.0, the default
Rust linker and three Cargo jobs. The probe uses ThinLTO, checked overflow,
32 codegen units for net-utils and jemalloc. The two target directories
used cached dependencies and fresh client objects. Use empty directories
for a new run so that removed codegen units cannot be selected.

```sh
set -eu
p=research/work-items/RE-012-node115-tcp-client
export CARGO_BUILD_JOBS=3
export RUSTDOC="$(rustup which --toolchain 1.95.0 rustdoc)"
for d in work/client-115-a work/client-115-b; do
  CARGO_TARGET_DIR="$d" RUSTFLAGS=-Csave-temps cargo +1.95.0 build \
    --manifest-path "$p/Cargo.toml" --release --offline --locked
  python3 -B "$p/check.py" "$d"
done
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --features tcp-client --lib tcp::client
for options in '' '--all-features' '--release --all-features'; do
  cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml $options
done
for pattern in test_node115_outbound_connect_ipv4_validation.py test_node115_consensus_outbound_age_gates.py 'test_*transport*115.py' test_first_party_byte_census_115.py test_node115_catalogue.py; do
  python3 -B -m unittest discover -s tests -p "$pattern"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

- Change types: non-ui
- Test results: Both builds reproduced the raw objects and records. The nine client tests exercise IPv4-mapped IPv6 acceptance followed by close, connection refusal, replacement, timeout, cancellation, failed writes, malformed or oversized replies, decoded framing, age boundaries, first recovery, reconnection and saturated drops. See [validation](validation.txt) for the crate and Python runs.
- Proof of change: The [probe](src/main.rs) retains multiple callers of the socket connector without taking the connector poll's address. These compilation contexts avoid forcing a returned pointer register. They do not reconstruct the enclosing callers. The `tcp-client` feature enables `async-tcp` and isolates additional concrete instantiations that changed the earlier stream comparison.
- Runtime logs: [Offline log](validation.txt), [full comparisons](records.json), [rebuilt object sections](rebuilt.hex) and [exploratory bodies](exploration.json). No public traffic or captured-node execution.

## Results and gaps

| Compared scope | Target bytes | Rebuilt bytes | Raw equal | Differences outside relocation fields |
| --- | ---: | ---: | ---: | --- |
| Stream connect poll `0x5ab3b90` | 2038 | 2038 | 1790 | 0 |
| Concrete constructor `0x4784d00` | 279 | 279 | 243 | 0 |
| Client connect `0x5ab2680` | 2009 | 1118 | — | different lengths |
| Client write `0x5ab2e60` | 3053 | 1118 | — | different lengths |
| Client connect cancellation `0x5a5b2e0` | 198 | 198 | 32 | 138 |
| Optional stream drop `0x5b26b00` | 197 | 10 | — | different lengths |
| Whole dequeue worker vs per-item send | 2907 | 1460 | — | different scopes |

All 1,742 connector bytes outside 74 four-byte PC32, PLT32 or GOTPCREL
fields agree. The replay checks the four rebuilt switch tables against the
native destinations, checks referenced literals and resolves call operands.
Each comparable body is an entire STT_FUNC against an entire unwind FDE.
The hex file uses decoded byte offsets in record order. No padding or
prefix comparisons. Nine new dependency functions contribute 1,036 bytes
separately. The constructor, Mio connect and I/O conversion already have
registry entries. No duplicate credit. The two client polls, registration
cleanup and optional stream cleanup are recorded as extent mismatches.

The exploratory bodies retain unsuccessful codegen trials. Numeric names
give net-utils and probe codegen-unit counts. Direct poll roots, borrowed
versus copied address matching, generic versus concrete construction and
one versus multiple callers affected the output. In a single-caller trial
the compiler inlined the whole connector. A generic constructor with shared
callers gave 2037 bytes and a direct call in place of the target's slot
call. No trial receives credit.

Tokio registration differs at offsets 17 and 24. PollEvented cleanup differs at 35 and 40.
The local I/O error cleanup has 173 bytes versus 209. Readiness polling
has 411 versus 434. Target source coordinates are recorded separately
from rebuilt paths. Unwind, helper closure, vtable data and final ELF layout
remain unresolved. No component gate requested. The next question is how
the outer timeout and inner poll are composed at `0x5ab2a85`.

Later pins: this manifest tracks `client/tests.rs`, which is `cfg(test)`
and not part of the release probe. The probe was not re-run after the
re-pins by PR #12110 and [RE-012-i3911-rpc-exchange-teardown](../RE-012-i3911-rpc-exchange-teardown/README.md#earlier-probes-after-the-clientrs-changes),
which records why `check.py` and the prior-tree recipe do not reproduce on main.
