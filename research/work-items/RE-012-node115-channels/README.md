# RE-012 | What does the queue count measure, and when does the outbound worker release a queued frame?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `transport`, base `043140db1f03cf49f10d462436a5f385ad28abb3`
with the working tree's [client](../RE-012-node115-tcp-client/README.md).
The changes cover [channel.rs](../../../src/net-utils/src/channel.rs),
[channel tests](../../../src/net-utils/src/channel/tests.rs),
[the queue worker](../../../src/net-utils/src/tcp/outbound.rs) and their
feature declarations in net-utils. The worker is a transport integration
slice of a consensus caller. Its outer FDE receives no transport credit.

## Observation

[The records](records.json) preserve ELF virtual addresses, complete
FDEs, 28 calls, four signed dispatch tables and eight panic coordinates.
The [earlier queue study](../RE-001-node115-channel-repoll-terminal/README.md)
establishes the raw terminal precedence. Following both source references
separates two different channel contracts.

| Operation | Metered receiver | Outbound worker |
| --- | --- | --- |
| Outer poll | 0x2ced6b0 | 0x5a7f6f0 |
| Source coordinate | net_utils/src/channel.rs 97:47 | node/src/consensus/network.rs 242:3 |
| Nested Tokio coordinate | unbounded.rs 167:47 | bounded.rs 243:47 |
| First queue read | 0x2ced7ae | 0x5a7f905 |
| Register wakeup | 0x2ced7c3 | 0x5a7f936 |
| Second queue read | 0x2ced7d3 | 0x5a7f94c |
| Block read function | 0x2ccf230 | 0x58193b0 |
| Slot size | 8 | 24 |
| Ready bitmap offset | 0x110 | 0x310 |
| Accounting | subtract two at +0x1c0, decrement a separate counter | release one bounded permit |

For the one-word path, the read tag 1 wins immediately. A zero payload
terminates. Otherwise `0x2ced7e3` subtracts two from the channel state
and `0x2ced7fe` decrements a second word at [[receiver+8]+0x10]. If the
first read is empty, registration precedes a second read, closing the
wakeup race. Pending stores state 3 in both state bytes. Empty and closed
returns bypass the auxiliary decrement. On the synchronous side the line
117:30 references at `0x2b1e24b` and `0x5ab71d1` lead to the same conditional
decrement, at `0x2b1e26e` and `0x5ab71ad`. The second case contains Tokio's
blocking wait loop.

The [forwarding sender](../RE-001-node115-timestamped-channel-forwarding/README.md)
at `0x2ced920` increments the auxiliary word before checking the channel.
It checks the low closed bit, reserves by adding two, writes a 16-byte
message to a 32-slot block, publishes the ready bit at +0x210 and wakes
the receiver. The closed branch calls the item destructor at `0x2ced9ff`
before undoing the increment at `0x2ceda04`. Its result tags 5 and 0 are
specific to this caller. This is a separate payload specialization from
the one-word receive. The evidence supports a shared count of outstanding
sends that includes in-flight sends. It does not establish a fixed bound
or a dropped-full counter for this path.

The bounded queue block indexes 32 slots using `(index & 31) * 24`.
The payload pointer comes first, then an Instant-shaped seconds word and
nanoseconds field. The latter has two spare values, 1,000,000,000 for
closed and 1,000,000,001 for empty. Empty after repoll at `0x5a7f963`
tests closure and `[channel+0x1e0] >> 1 == [channel+0x1e8]`. This waits
for held permits even with no queued frame. The two payload routes each
acquire a byte lock at +0x1c0 and pass one to `0x5ce5310`. The build enables
Tokio's parking_lot feature on this evidence. Exact feature provenance is open.

The [age, connect and write decisions](../RE-012-node115-tcp-client/README.md)
run before the next dequeue. Resume states 3, 4 and 5 select receive,
connect and write respectively. The send reads pointer and length at
allocation +0x18. Early stale and normal completion decrement the first
word at `0x5a7fb09` or `0x5a7fec4`. Last release goes through `0x64e4cb8`
to `0x5a8e7c0`, which uses capacity at +0x10 and a 40-byte allocation.
This supports `Arc<Vec<u8>>`. Closure drops an installed stream, releases
the description and disposes of the receiver at `0x5a7ff8a`.

## Implementation and comparison

The `channels` feature uses Tokio MPSC with separate sender and receiver
ownership. Rust relaxed atomic operations preserve the auxiliary count
independently of Tokio's own publication order. Atomic width, exact memory
ordering and general application type names are inferred. The send result
is projected to a boolean. The queue never clones the message. The existing
synchronous bounded helper remains available. With `tcp-client` enabled
as well, `tcp::outbound::run` drains a supplied bounded receiver of shared,
timestamped frames using the reconstructed per-destination client. Queue
capacity, peer discovery, task spawning and logging are caller concerns.

[check.py](check.py) compares complete STT_FUNC sections to whole FDEs.
[rebuilt.hex](rebuilt.hex) is in record order with decoded byte offsets.
The comparison excludes only recorded four-byte PC32 and GOTPCREL fields
for the two queue helpers. Each has three operands. Both bind the deallocator
and unwrap failure slots and their own Tokio list.rs 416:45 location.
The records keep the full raw code and offsets. The wakeup function has
R_X86_64_TPOFF32 relocations outside the catalogue mask set. Its 70 raw
differences are all retained with no mask. Differing lengths get no
alignment, partial matches or byte credit.

| Window | Target | Rebuild | Raw equal | Outside relocation fields |
| --- | ---: | ---: | ---: | --- |
| One-word pop | 403 | 403 | 391 | all equal |
| Queued frame pop | 478 | 478 | 469 | all equal |
| Metered receive poll | 613 | 609 | — | different lengths |
| Outbound worker | 2907 | 4775 | — | different lengths |
| AtomicWaker registration | 769 | 769 | 699 | raw only |
| Send with stand-in payload | 276 | 205 | — | different specialization |
| Blocking receive with stand-in payload | 1221 | 106 | — | different specialization |

The small receive driver keeps the queue read and outer poll separate.
Combining the receive probe with the worker also produced a 238-byte
outer poll and a 438-byte queue pop with different inlining. The log
preserves codegen-unit trials. These are exploratory outputs. The accepted
two queue reads are dependency windows totaling 881 bytes. No first-party
match or gate change is claimed. Next resolve the outer receive's register
allocation and the send specialization's destructor and return type.

## Reproduction

The commands below describe the original client revision. For the same
comparison in the updated checkout use the
[isolated build with the pinned client](../RE-012-node115-client-deadlines/README.md#earlier-client-and-channel-comparisons).

Use Linux x86-64, Python 3.14.10, Rust 1.95.0, cached locked crates and
the pinned ELF. GNU objdump 2.47 supplied Intel syntax disassembly on
the selected FDEs. The replay reads ELF records directly. The build uses
ThinLTO, checked overflow, jemalloc and 32 codegen units for net-utils.
The two builds used separate targets with cached dependencies. Run at the
repository root with new target directories.

```sh
set -eu
p=research/work-items/RE-012-node115-channels
export CARGO_BUILD_JOBS=3
export RUSTDOC="$(rustup which --toolchain 1.95.0 rustdoc)"
for d in work/channel-115-a work/channel-115-b; do
  CARGO_TARGET_DIR="$d" RUSTFLAGS=-Csave-temps cargo +1.95.0 build \
    --release --offline --locked --bins --manifest-path "$p/Cargo.toml"
  python3 -B "$p/check.py" "$d"
done
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --features tcp-client,channels --lib -- channel::tests tcp::outbound::tests
for opts in '' '--all-features' '--release --all-features'; do
  cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml $opts
done
for pattern in test_node115_channel_repoll_terminal.py test_node115_timestamped_channel_forwarding.py; do
  python3 -B -m unittest discover -s tests -p "$pattern"
done
(cd "$p" && sha256sum --check MANIFEST.sha256)
```

## Evidence

- Change types: non-ui
- Test results: [Offline runs](validation.txt) cover registration, repoll, cancellation, last-sender wake, closed-send destructor order, 97 buffered messages, 33 ordered frames after one stale item, and an outstanding bounded permit during closure. Replay rejects mutations to 28 calls, 20 fields, 34 branch fields, 18 dispatch entries, two opcodes and six relocation operands.
- Proof of change: The bounded worker and metered unbounded receiver now exercise distinct capacity and closure semantics directly against the observed control flow.
- Runtime logs: [Validation](validation.txt) and [complete replay](records.json) use synthetic data and ephemeral loopback only. No captured executable, public networking or private fixtures were used.
