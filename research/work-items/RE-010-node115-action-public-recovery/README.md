# RE-010 / RE-005 · Node #115 action signer recovery

The direct, inner multisig and outer multisig calls at 0x36aae79,
0x421becf and 0x3d385bb all read slot 0x64e0ad8. It resolves to the
complete 1,247-byte FDE at 0x1536a90..0x1536f6f. This is the recovery
boundary used by the [action signing probes](../RE-005-node115-action-signing/README.md).
It also serves other components. The registry credits the shared function
once under action-wire. The Linux x86-64 input is
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Work is based on `043140db1f03cf49f10d462436a5f385ad28abb3`.

## Which recovery IDs reach the curve?

The two little-endian 256-bit integers at signature offsets 0 and 32
become two big-endian integers for the compact parser. The jump table at
0x466818 handles v at +64 up to 28. Larger values take the comparison
against 34. For v equal to 0 or 27 the ID is zero. For 1 or 28 it is one.
From 35 to 255 it is the low bit of the bitwise complement. The other
31 values go straight to error 6. An out-of-range scalar or failed public
point recovery produces error 3. The error conversion takes place at
0x14cca30. Success hashes the 64 coordinate bytes after the uncompressed
prefix and returns bytes 12 through 31.

| Slot | Target | Observed use |
|---|---|---|
| 0x64df9d0 | 0x64ffaa0 then 0x64da2c0 | Static context for parsing and serialization |
| 0x64df9d8 | 0x632b660 | Parse compact signature and ID |
| 0x64df9e0 | 0x632b7b0 | Recover with the unchanged digest |
| 0x64df9e8 | 0x632b480 | Serialize with flag 2 and output length 65 |
| 0x64df9f0 | 0x5c87d50 | Initialize via Once on the cold path |

The cell at 0x64f00a0 references 0x5c4dfd0. The state word at +8 starts
at 3. The initializer supplies flag 0x101 to both native context calls.
The independent Rust candidate uses a LazyLock of a verification-only
context. Its function, 16-byte cell, Once closure and vtable shim match
the target after the recorded relocations. The compiler emits identical
instructions for both Once methods. The two vtable positions establish
which symbols to compare. The static C context is also 208 bytes with
two absolute callback fields. Existing native comparisons label both
callback bodies as error callbacks. The source table distinguishes the
illegal-argument slot at +168 and error slot at +184. This packet records
those edges without assigning unique source identities to folded helpers.

## Results and limits

| New rows | Raw equal | Outside relocation fields | Exception tables |
|---|---:|---:|---:|
| Recovery wrapper | 1,183/1,247 | 1,183/1,183 | None |
| Ten dependencies | 481/595 | 471/471 | 40/40 bytes |

[linked.py](linked.py) checks full FDE and STT_FUNC extents and every
disp32 field. It follows the error object table to six methods. Two of
these are independently compared at 0x14cbce0 and 0x14cb8c0. The cross-checks
in [records.json](records.json) earn no additional bytes. On base c9225d025, these two functions,
LazyLock at 0x1553950 and the allocation error path at 0x141e251 lack
registry entries. The verifier checks their complete target FDE extents
and SHA-256 values directly. The source
and target 16-byte Rust type identifiers for downcasting differ at
the reference to 0x451ef0. The secp256k1 source prefix also differs.
The same context.rs line 204 column 73 and version 0.29.0 survive.
Nested trait methods beyond the checked bodies, complete ABI, the
remaining data graph and linked identity remain open.

The initial one-unit build emitted a 160-byte allocation helper versus
158 bytes at 0x14cc260. Eight codegen units give matching bodies for both
the helper and its caller without changing the release optimization level.
The input includes a payload-bearing invalid parity conversion as a
separate API control. Without this control specialization drops the
second error field and produces 41 bytes versus 45 at 0x14cca30.
No opcode, immediate, stack offset or branch field is masked. Function
names are inferred from source and checked edges. This is an isolated
rebuild and gives no whole-binary or component identity claim.

## Evidence

Change types: non-ui

Test results: [validation.txt](validation.txt) records the locked offline
builds, static and Rust checks, and the original failed census count.
Adding one first-party and ten dependency FDEs blocked the fixed total
assertions at 4,907 and 63,093. The totals now include the 11 new entries.
All previous comparison checks still apply. Both builds use the existing
[secp256k1 0.29.0 and sys 0.10.0 dependency graph](../../../src/node115-consensus/Cargo.toml)
and [locked SV1 crates](../RE-002-node115-thinlto-std-vendor-census/sv1/Cargo.lock).
The [five vendored packages](packages.tsv) retain their original licenses.

Proof of change: [signature.rs](signature.rs) and [driver.rs](driver.rs)
reconstruct the boundary in isolation. [rebuilt.hex](rebuilt.hex)
contains the emitted code before relocation. The
[node integration test](../../../src/hl-node/tests/action_signing.rs)
uses the existing recovery trait and the consensus verification provider
for all 290 [vectors](recovery.tsv). These include all 256 recovery bytes,
typed and Agent digests, scalar bounds, high s and invalid points.

Runtime logs: [traces.py](traces.py) checks 870 static instruction traces
with warm and cold state. It models the three native calls, Once and the
error conversion. It uses the public scalar example and independent
affine arithmetic from [recovery.py](../RE-005-node115-action-signing/recovery.py)
to supply the public point and checks opaque value forwarding. A third
pass follows the target Keccak instructions. The two separately linked
Rust programs call the compiled curve library. No captured program,
network access, private key or signing operation was used.

From the repository root with the offline cache populated, run

```sh
d=research/work-items/RE-010-node115-action-public-recovery
bash "$d/build.sh"
python3 -B "$d/linked.py"
python3 -B "$d/traces.py"
python3 -B -m unittest tests.test_first_party_byte_census_115 tests.test_action_wire_closure_115 tests.test_wave20_consolidation_115 -v
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test action_signing
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
