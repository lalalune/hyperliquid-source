# RE-012 · Issue #3911 · Synchronous metered receive

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `919b287a3862753dd12f04ad84b687978d2d14cb`. All addresses are
linked ELF virtual addresses. Static analysis only.

## Which result owns the payload?

The [replay caller](../RE-012-node115-gossip-replay-inbox/README.md)
at `0x5a6e328` invokes the single FDE `0x5ab6df0..0x5ab72b5`. Across
the two probes at `0x5ab6f81` and `0x5ab6fba`, the pending reader
registers a waker through `0x64e0518`. A successful pop subtracts two
from the queue word at +0x1c0. After the wait loop the code copies a
16-byte payload into return storage at +8, drops the waker, then writes
the tag at `0x5ab719c`. A zero tag bypasses the decrement at `0x5ab71ad`.
The guard at `0x5ab6e4f` can reject a blocking call before either probe.

[Receiver::blocking_recv](../../../src/net-utils/src/channel.rs) now
returns the original Option and tests its tag to update the separate
meter. The prior early return via `?` reconstructed the same high-level
values but materialized the payload after the tag test. With the same
driver and no path remapping it emitted 1246 bytes, SHA-256
`73fc1289970ade869ab3735d41e71d410cebec8ce33b3b03c8c98c586a5b90d8`.
The new link emits 1221 bytes. The [driver](src/main.rs) instantiates
one receive with an inferred two-variant ownership envelope. The item
is 16 bytes, Option is 24. A tuple with a non-null second Arc leaves
a niche for Option and changes the return ABI. The opaque pointees
do not establish the application's full message types.

## Independent comparison

The [shard](../../byte-windows/transport-b-blocking-recv.json) uses the
entire unchanged [post-ThinLTO object section](rebuilt.hex) with its
own 47 ELF RELA entries. 1055 of 1221 bytes are equal before masking.
Four GOTTPOFF loads undergo the register-preserving IE to LE relaxation.
This accounts for 12 instruction bytes in addition to the 188 bytes of
four-byte fields. All 1021 other bytes match. No filled object fields,
target-derived build inputs or reused twin bodies.

The [linked Rust function](linked.hex) independently has 1085 raw equal
bytes and the same 13 LSDA call-site rows as the node. [Records](records.json)
bind the two TLS bases and members, direct functions, GOT slots, unwind
import, four RawWaker callbacks, both AccessError Debug tables, panic
messages and source locations. The [checker](verify.py) compares both
images with the object and checks the link field positions and types.

This is a relocation-qualified comparison of one method. Its dependencies
receive no credit. Rx::pop is 422 bytes against 463 and RestoreOnPending
is 85 against 86. All three panic message literals agree. The four
Location paths differ and channel.rs is 75:31 against 117:30. The
three Tokio coordinates agree. TLS placement, transitive helpers, CFI
and whole-component identity remain open. Next compare the replay
payload specialization inside Rx::pop and its block-release calls.

## Rebuild on 2026-12-19

The live `src/net-utils/src/channel.rs` changed after 7444817c86 and
79c44c2b01 moved this receive to line 134, so the old build failed its
source-site check, and `--locked` no longer resolved because
`src/net-utils` now requires `serde_json =1.0.152`. The driver now
compiles the receiver from `net_utils/src/channel.rs` in this packet,
a byte-identical copy of the historical source that
[channel-send-history](../RE-012-i3911-channel-send-history/README.md)
already pinned for this packet (SHA-256 `553ed5bd...`). A two-line
`net_utils/lib.rs` keeps the `net_utils::channel` module path. The
driver adds a direct Tokio dependency with the `sync` and
`parking_lot` features that net-utils already enabled, and the
`serde_json` patch points to 1.0.152. The object body in
[rebuilt.hex](rebuilt.hex) is unchanged: 1055 of 1221 bytes are raw-equal
and all 1021 bytes outside relocation fields are equal, with 13 equal
LSDA rows. Only the link layout and the digest of the remapped Location
path changed in [records.json](records.json) and [linked.hex](linked.hex).
See the dated section at the end of [offline.log](offline.log).

## Evidence

Change types: non-ui

Test results: Run at repository root with rustc 1.95.0. The edition 2021
driver uses opt-level 3, ThinLTO, checked overflow, one codegen unit
and tikv-jemallocator 0.6.0. The existing edition 2024 net-utils
dependency uses 24 units. The path remap in the script replaces only
the local checkout root with a dot. Neither driver nor capture runs.

```bash
p=research/work-items/RE-012-i3911-b-blocking-recv
bash "$p/rebuild.sh"
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --all-features
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --all-features --release
python3 -B -m unittest -v tests/test_transport_b_*_115.py
python3 tools/byte_window_overlaps.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: The [guard regression](../../../src/net-utils/src/channel/tests.rs)
checks panic before consumption, both owners after recovery, and repeated
terminal reads. [Static controls](../../../tests/test_transport_b_blocking_recv_115.py)
cover each unmasked byte, each linked operand and six callback slots.
The previous channels manifest follows the two active Rust files.

Runtime logs: [Offline excerpts](offline.log) include the first and
second links. Changing the generic method also moved helpers in the
[RPC](../RE-012-i3911-b-rpc-alert/README.md) and
[writer](../RE-012-i3911-b-raw-timeout/README.md) links. Both previous
scripts initially detected this drift. Each now verifies the new output
hashes in after-recv.sha256 and retains fresh comparisons under work/.
Use the base revision for the historical links. The four poll extents
and the RPC's 30 dispatch destinations are unchanged. No gate change.
