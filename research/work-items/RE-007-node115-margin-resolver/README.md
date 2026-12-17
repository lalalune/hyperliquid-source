# RE-007 · Borrowed margin-table resolver

Issue #3916, component `risk`, based on `7f37c5f1d46c0d90577a829299ff555b2fd8575b`.
Linux x86-64 `artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All ranges are linked VAs with exclusive ends.

## What does ID zero resolve to?

The [earlier model](../RE-007-node115-clearinghouse-margin-user-state/)
rejects zero in its checked API. The native resolver at `0x3c43150..0x3c432f4`
returns a borrowed view for zero. Empty storage is checked later by
[the first-tier reader](../RE-007-node115-first-tier/). The new low-level
resolver preserves this distinction without changing the existing checked API.

* Three sampled calls at `0x297c489`, `0x2c80205` and `0x2f0642b` use
  slot `0x64e6dc0`. The branch at `0x3c43160` sends unsigned IDs 50 and
  above to the custom map. Smaller IDs use a 32-byte stride from
  `0x64fb8f0`, return the pair (1, 0), and copy the word at store +88.
* The state load at `0x3c43169` addresses `0x64fd8f0`. On initialization,
  the vtable at `0x646ea10` has methods `0x38df550` and `0x38db280`.
  Each calls through the first word of the lazy storage and copies 8192
  bytes back. The initial RELATIVE relocation at `0x64fb8f0` selects
  `0x38dfb50..0x38e00fa`.
* The 32 bytes at `0x458820` decode to (0, 8, 0, 0). The loop at
  `0x38dfba0` repeats this empty deque layout for the whole array.
  `0x38dfbe6` starts the next loop at 1. `0x38dfc66` sets the byte at
  row +24 from R15B, while row +16 and +0 are zero. The insertion at
  `0x38dfca5` uses helper `0x370dff0`, whose empty leaf case writes
  the key at node +360 and copies 32 value bytes at node +0. The key
  in the entry at stack +72 was cleared at `0x38dfc90`. Collection
  calls at `0x38dfd0f` and `0x38dfd1a` precede the indexed assignment
  at `0x38dfc35`. The saved index is tested against 255 at `0x38dfc38`.
  The final copy at `0x38e0088` passes 8192 bytes. Index zero keeps
  its initial empty representation. Entries 50 through 255 are outside
  the resolver's built-in branch.
* Custom storage at +48 uses either a tree with 64-byte values or a
  wrapped deque with 72-byte key/value pairs. A missing ID reaches
  `perp_meta.rs:247:72`. The hit at `0x3c43272` returns the words at
  value +8, +16, the address of +24, and the word at +56.

## Inference and comparison

`src/clearinghouse/src/margin_resolver.rs` infers a String and borrowed
str from the pointer/length pair. The metadata word remains opaque.
The local initializer constructs the final single-entry deques directly.
It initializes the opaque second row word to zero locally. Its native value,
intermediate collection and allocation behavior, exception paths, vtable
bodies and static data placement remain unproven.

A direct construction with a string slice produced 428 bytes. Separating
the built-in and custom constructors produces 420 bytes twice under ThinLTO.
One complete resolver compared, zero raw-equal, one relocation-qualified,
zero extent mismatches. Of 420 bytes, 381 agree raw, 380/380 outside the
ten four-byte ELF relocations. The exact operands and raw differences
are in [records.json](records.json). Unlinked Rust output is in
[source.hex](source.hex).

| Object offsets | ELF kind | Addend | Linked destination |
| --- | --- | --- | --- |
| 27, 359 | PC32 | 8188 | `0x64fd8f0` initialization state |
| 46, 337 | PC32 | -4 | `0x64fb8f0` array |
| 221 | PLT32 | -4 | `0x4556c50` deque search |
| 366, 373 | PC32 | -4 | `0x646ea10` vtable and `0x646ea38` once.rs 219:20 |
| 395 | GOTPCREL | -4 | `0x64df9f0` → `0x5c87d50` |
| 410 | PC32 | -4 | `0x64768c0` perp_meta.rs 247:72 |
| 416 | GOTPCREL | -4 | `0x64df830` → `0x1680c10` |

The separate search wrapper produced 285 bytes versus 283 in the target.
Both hashes are retained without caller credit for the helper. Next compare
the deque search directly and determine the metadata word's downstream use.
No gate changes.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12.3, GNU binutils 2.42, rustc 1.95.0
(LLVM 22.1.2). From repository root run the commands below.

Proof of change: the registry previously omitted this resolver. Tests
exercise built-ins including zero and 49, wrapped and multi-level custom
storage, ID 50, u32::MAX, missing IDs and borrowed pointer identity.

Runtime logs: [offline.log](offline.log) and [records.json](records.json)
record the checked builds, source and target hashes, and rejection of
shortened code, changed threshold, redirected search and missing relocation.
No captured program was executed.

```sh
R=research/work-items/RE-007-node115-margin-resolver
objdump -d -Mintel --start-address=0x3c43150 --stop-address=0x3c432f4 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x38dfb50 --stop-address=0x38e00fa artifacts/node/115/hl-node
python3 "$R/verify.py"
make fde-index
python3 -m unittest tests.test_risk_closure_115 tests.test_clearinghouse_margin_user_state_115 -v
cargo +1.95.0 test --offline --locked --manifest-path src/clearinghouse/Cargo.toml
(cd "$R" && sha256sum -c MANIFEST.sha256)
```
