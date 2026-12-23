# RE-002 #3929 · primitive-types formatting callers on node #115

Linux x86-64, base `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Static input `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Results for coordinator review

Four existing foundation windows qualify for stronger placement evidence.
The new Rust probe resolves all ten four-byte fields across 168 bytes,
with 128 bytes equal before placement. No new denominator or gate credit.

| Start | Object equal | Verified | Callback or tail destination |
|---|---:|---:|---|
| 0x150d0c0 | 39 | 51 | H160 Debug |
| 0x4228d20 | 42 | 54 | 0x150d0c0 through the borrowed address |
| 0x4228da0 | 42 | 54 | H160 Debug directly after dereference |
| 0x169caf0 | 5 | 9 | U256 Display after dereference |

The last row's earlier rustc_demangle Display symbol describes a matching
instruction shape. The actual indirect jump uses the unique GOT slot for
0x5bb7a30. The first three pass one argument to core::fmt::write.
The [action wire analysis](../RE-005-node115-whole-action-wire-proof/README.md)
already traced both 54-byte paths. Here a single compilation with real H160
and U256 dependencies predicts the distinct callback fields and the rest of
each caller, including the difference between the two address paths.
Address is an independent transparent wrapper. Its name, original trait,
business meaning and private implementation remain unknown.

## Inputs and limits

The [inventory](../RE-002-node115-vendor-inventory/inventory.json) lists
src/lib.rs without a version. The [build record](../RE-002-build-provenance/provenance-115.json)
points to the vendor prefix at file offset 0x44f0b5 within the unique full
path at 0x44f098. Five RELATIVE entries reference that path. Both U256
Display location fields reach 0x64bd670 with length 64 and line 38 column 1,
also observed in the freshly compiled object's location coordinates.

The earlier [link probe](../RE-002-node115-primitive-types-link/README.md)
could not resolve rustversion from the offline index here. This separate
locked consumer uses crates.io primitive-types 0.12.2 without default
features, fixed-hash 0.8.0 and uint 0.9.5. Cargo.lock pins all seven public
inputs. The 58 and 555 byte formatter sections match the earlier unlinked
hashes even with this smaller feature set. The verifier checks their actual
relocation offsets, kinds, addends and GOT symbol prefixes against prior
records and compares the prior linked slices directly with the ELF.
Helper placements reuse that proof. This does not establish a unique release,
exclude fork edits elsewhere, or recover node Cargo flags or lockfile.

## Method and checks

The caller verifier takes the two-byte template placement from the separate
[print-address peer](../RE-012-i11358-print-address/README.md) at 0x4301af0.
It selects unique R_X86_64_RELATIVE GOT slots by destination. For each object
relocation it compares destination plus addend minus field VA with the ELF
field (type 2 PC32 or 9 GOTPCREL). All intervening bytes compare directly.
No code is patched. The log retains both hex inputs and relocation details.
The verifier decodes each straight-line body, checks return or tail jump,
reads signed PC-relative FDE starts and extents from .eh_frame and compares
CIE and CFI with the object, ignoring trailing zero NOP padding in FDE tails.
It rejects swapped callback predictions, one bit flip per field and per
entry opcode, and a truncated tail adapter. No captured code runs.

Packet changes consist of the Rust consumer, manifest and lock, static
verifier, [raw output](offline.log), this report and checksums. Boat
`make doctor` and `make verify` passed at base. Doctor reported analysis
ready and exact rebuild unavailable. Replay from the root with cached crates,
Rust 1.95.0, binutils, Capstone and pyelftools. The verifier invokes offline
locked Cargo with two jobs in a fresh work directory. Catalogue counts in
the log refer to the tested base and may change after registration.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-primitive-types-proof
python3 "$p/verify.py" > work/pt-replay.log
cmp "$p/offline.log" work/pt-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
