# RE-009 · Metadata during EVM restore

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` plus local storage work.
The bounded question is which restore decisions depend on the second
metadata result and when the shared argument cache is read.

## Direct observations

Each site in the table calls through the specified target's GOT slot.
The [discovery checks](../RE-009-node115-checkpoint-probes/README.md)
establish two reads on first success, use of the second result for file
type and observation of 0x64f01d8 if only that read fails. For a single
existence test, 0x1502dcf calls the metadata slot directly.

| FDE | Directory 0x1500a60 | File 0x1500d20 | Other operation |
| --- | --- | --- | --- |
| Restore 0x44681e0 | 0x44682ad | 0x4468494, 0x44685a6 | Live directory, marker, optional hash file |
| Directory copy 0x15028f0 | 0x1502920, 0x15029b7 | | Source precedes destination parent |
| Touch 0x1505a50 | 0x1505afa | 0x1505a69 | Recheck marker before publication |
| Sidecar copy 0x1505de0 | 0x1505e96 | 0x1505e04 | Recheck source before retry loop |
| Parent 0x15020f0 | 0x1502178 | | Called by height writer at 0x422f510 |
| Temporary path 0x1502f90 | 0x15030d9, 0x15031dc | | Preferred and fallback parents |
| Write 0x15024a0 | 0x1502603 | | Recheck destination parent before move |
| Move 0x1502da0 | | | One metadata call to 0x5c9c810 |

The restore reads 0x64f01d8 at 0x446827f before checking the live home,
at 0x4468546 after touch and at 0x44687b4 after the height result. The
existing-marker branch at 0x44684b4 skips both touch and the sidecar.
Failure to create the live home reaches 0x1500b90 at 0x4468984 and an
unwrap failure. The production Rust adapter returns the error to its
caller. The native fixture exercises the unwrap separately.

The seven parent walks compare the UTF-8 conversion result to 1 before
selecting the original path or its parent. The predicate at 0x15020f0
still differs from the [Rust projection](../RE-009-node115-db-hub-ownership/README.md)
at offsets 105, 108 and 109. The rebuilt test compares a byte to zero
and branches on inequality. The target tests a dword for equality to one.
No new byte window is claimed.

## Implementation and limits

Discovery and restore include the same Rust implementation in
[metadata_probe.rs](../../../src/node115-base/src/metadata_probe.rs).
DbHome passes the owner's cache initializer throughout restore. The
standalone copy and discovery APIs each have a separate local cache.
The directory source error, missing sidecar on recheck and missing move
source now use the bounded formatter at 0x14ce760. Offline inputs are
synthetic. The adapter retains command injection for tests and exposes
publication errors that the target drops. No concurrent filesystem
equivalence is claimed.

## Checks

Run `bash research/work-items/RE-009-node115-restore-metadata/check.sh`
from the repository root with Rust 1.95.0 and the locked build inputs
cached. The verifier decodes 11 complete FDEs, binds the calls and checks
67 redirected operands and branches. trace.json contains the FDE hashes,
addresses and branch targets. validation.txt includes the debug and
release tests, including shared tests compiled into multiple crates.
These exercise disappearance and replacement between reads, source
failure before destination creation, owner initialization before live
creation, a blocked parent, sidecar disappearance before retries and
UTF-8 truncation. The [exact](../RE-009-node115-exact-evm-restore/README.md)
and [owned](../RE-009-node115-owned-evm-restore/README.md) offline
RocksDB fixtures provide additional integration checks. No captured
node or visor ran.
