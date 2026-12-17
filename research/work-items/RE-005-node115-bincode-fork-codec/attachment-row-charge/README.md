# RE-005 | Attachment vectors in the serialization fork

Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ae77d8c58ffd4e29130113e343e548e780e39371.

## Evidence

Change types: non-ui
Proof of change: Base had no Attachment Decode. Adding just the row decoder
to src/bincode-fork/src/de.rs exposed two failures with generic Vec accounting.
It rejected two rows with four payload bytes at limit 92, charging 104
before visiting a row. At floor(u64::MAX/40) rows it retained 8 instead
of committing u64::MAX-7. The specialized Vec decoder now passes explicit
charge 40 into the shared reservation and refund loop.
Runtime logs: before.log (row-only control), after.log and static.log.
Test results: 28/28 debug and release, including 74 vector cases checked
against the separate attachment reader's cursor, charge and success/error
and explicit fork errors. These include 64 ID cuts, second blob shortfall
versus budget precedence, unlimited mode, empty vector, multiplication
and addition overflow and exact fit.

In static.log the caller excerpt inside ELF VA [0x4fbad90,0x4fbb008)
selects 0x4e04e90 at 0x4fbaec1 and calls 0x5824840 at 0x4fbaed0.
The remaining selected functions have full FDE disassembly. The vector
calls 0x5821250, multiplies by 0x28 and checks overflow before the
charge store at 0x582488f. The limit comparison follows the store.
At 0x5824975 it refunds 40 before dispatching through r14 with the
same reader. The callback calls fixed32 and then 0x5824b60, whose
length goes through 0x5821250 again. Carry precedes the blob charge
store at 0x5824b9f. Budget rejection (2) precedes short payload (1)
at 0x5824bdd. Only success advances past the payload after memcpy.

The ID and owned bytes interpretation follows RE-005-node115-attachment-reader-state.
The reconstructed Arc slice adds a length to the native single pointer.
The local allocation cap uses 48-byte rows (21845 initial rows maximum)
while the native cap is 0x6666 rows. Logical charges and cursor are
compared independently of capacity. No claim for arrays of attachments,
outer block decoding or cleanup identity. Next trace the preceding
header reader in 0x4fbad90 for error precedence before vector entry.

## Reproduce

From repository root, use the Linux x86-64 tools in static.log.
To reproduce before.log, add tests/attachment_rows.rs and only the Attachment Decode impl with its decode method (omit the decode_vec override) to the base crate
and append --test attachment_rows to the debug command. Paths redacted in Cargo logs.

```sh
bash research/work-items/RE-005-node115-bincode-fork-codec/attachment-row-charge/static.sh
cargo test --offline --locked --manifest-path src/bincode-fork/Cargo.toml
cargo test --offline --locked --manifest-path src/bincode-fork/Cargo.toml --release
```

Only reconstructed Rust executed. Standard little-endian varint slice behavior
is in scope. Other configurations, original source type names, allocator and
unwind behavior, native ABI and compiled equivalence remain unverified.
No masks, window registration or gate requested.
