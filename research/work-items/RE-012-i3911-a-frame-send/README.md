# RE-012 / Issue #3911 · Listener frame channel handoff

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Transport, based on a65b43aa4f. Addresses are ELF VAs. The
[inventory](../RE-012-node115-transport-mapped-inventory/inventory.tsv)
left 0x2cede00 unassigned between metered channel functions.

## Observations

The poll at 0x2af9c10 calls the listener frame reader at 0x2af9c75.
The three words at rsp, rsp+8 and rsp+16 go to r14, r12 and r13.
The first word is tested against two reserved values at 0x2af9c8c
and 0x2af9ce5. On the continuing path the third word is passed in
rcx to the check at 0x2af9d31. A nonzero result releases the buffer.
The zero branch copies all three words to rsp+64, loads the sender
from offset 232 and passes the [server.rs:613:50 location](../RE-001-node115-loc-edge-2af9d65/README.md)
before calling 0x2cede00 at 0x2af9d71. Execution rejoins without
testing AL. Vec of u8 is inferred from this transfer and the
byte-sized allocation release on both rejection paths.

The callee increments the auxiliary counter at 0x2cede0f before
checking the low bit of the permit word at +448. At 0x2cede46 it
attempts to add two. The owned payload goes to a 32-slot block with
24 bytes per slot, followed by ready-bit publication at +784.
The dynamic call at 0x2cedef8 uses offset 8 of the registered waker
table. Its runtime target is unknown. A rejected nonempty allocation
is freed at 0x2cedf0f before the auxiliary count rolls back. The
zero-capacity case skips deallocation. The return tags agree with
the [other senders](../RE-012-node115-channel-forwarder-workers/README.md).

## Reconstruction

[Sender::send_status](../../../src/net-utils/src/channel.rs) preserves
the existing boolean API through send. Result with a five-variant error
is a sufficient layout. Only Closed is generated here and the remaining
names are placeholders. The count is incremented before the handoff.
A safe ManuallyDrop round trip keeps the move of the frame words ahead
of the permit check. It immediately restores ordinary ownership. This
is a compiler observation, with no inference about the original spelling.
The direct move produced 327 bytes, with the three loads after the
reservation. The [test](../../../src/net-utils/src/channel/tests.rs)
crosses the 32-slot boundary, checks FIFO order and rejects frames with
zero, reserved and occupied storage after closure.

The [object comparison](records.json) checks a complete 339-byte FDE
and STT_FUNC. All 319 positions outside five four-byte compiler
relocations agree. The 16 exception-table bytes agree. The [source
bytes](rebuilt.hex) are extracted before linking and no operand is
placed. The only exclusions are PC32, PLT32 and GOTPCREL fields
from the actual Rust objects. The sender has four call destinations,
including two calls to the same deallocator. The dynamic waker call
has no excluded bytes.

The find_block call at 0x2cede72 leads to 0x2cd01d0. Its complete
434-byte body agrees outside four fields, including its 800-byte block
allocation. The verifier follows the allocator, allocation failure and
overflow slots. The panic Location at 0x644ee98 has the same block.rs
line 361 column 36 and a different vendor prefix. That helper gets no
new credit. No other payload type, listener poll, full channel layout
or identity gate is claimed. Next, establish the payload variant and
drop semantics of the neighboring senders.

## Evidence

- Change types: non-ui
- Proof of change: [Bindings](records.json) and [negative tests](../../../tests/test_transport_a_frame_send_115.py).
- Test results: [Offline log](offline.log) includes two builds, static comparisons and synthetic queue tests.
- Runtime logs: [Offline checks](offline.log) only. Neither captured executable nor the compile-only driver was run.

From the checkout root, use Python 3.12 and rustc 1.95.0. The comparison
uses edition 2021, opt-level 3, ThinLTO, one codegen unit, overflow checks,
Tokio 1.53.1 and tikv-jemallocator 0.6.0. GNU objdump 2.42 was used
for the caller. Cargo tests run separately under the crate's test profile.

```sh
d=research/work-items/RE-012-i3911-a-frame-send
for run in 1 2; do
    w=$(mktemp -d work/send.XXXXXX)
    RUSTFLAGS=-Csave-temps cargo +1.95.0 build --release --offline --locked --manifest-path "$d/Cargo.toml" --target-dir "$w"
    python3 -B "$d/verify_send.py" "$w"
done
objdump -d -Mintel --no-show-raw-insn --start-address=0x2af9c10 --stop-address=0x2af9d76 artifacts/node/115/hl-node
python3 -B -m unittest discover -s tests -p test_transport_a_frame_send_115.py -v
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --features channels,rate-files
python3 tools/byte_window_overlaps.py
(cd "$d" && sha256sum --quiet -c MANIFEST.sha256)
```

The previous channels manifest tracked live Rust sources. Its old
channel.rs and channel/tests.rs pins at a65b43aa4f were
`cf2f944ff5af9a590834f94fa51a782bb6aa3e8b9dab231e20a0ffc8d39f6a91`
and `3dab89d7d1670be4f0ff5633ac0655c54ced53e510f1149ad31dbd9a8ee4a231`.
That packet's historical comparison is unchanged.
