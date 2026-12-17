# RE-005 greeting map normalization at `0x2ce1dc0`

Linux x86-64 node #115, serialization, closed issue #3907. The target is
`artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The source baseline is the deque-size revision `5b7fc0077e`. Static ELF
reads and independent compilation only. Neither executable nor the
comparison probe is run.

## Evidence

The [earlier fork decoder](../RE-005-node115-bincode-fork-codec/abci-hash/)
returns duplicate rows in wire order. The [gossip observations](../RE-012-node115-gossip-map-quorum/)
identified the receiver's duplicate policy. The [fork implementation](../../../src/bincode-fork/src/abci.rs)
now offers both representations. Decode as `GreetingHash` for the original
rows or `NormalizedGreetingHash` for the receiver's ordered containers.
Both are aliases of `GreetingHashWith` and share the same tag handling,
metering, unkeyed signatures and fixed record logic. Variant glob imports
can use `GreetingHashWith::*`. The outer stream decoder still uses the
wire representation. No transport or consensus code changed.

[Static records](records.json) check the following lower-address path.

* The call at `0x2ceaf98` reaches the 3,186-byte FDE at `0x2ce1dc0`.
  Its selector diagnostic references `GreetingHash` at `0x60f7b7` and
  the inclusive range 0 through 2 at `0x456bb0`.
* Tag 1 calls `0x27392f0`. The first vector at `0x232c5f0` uses row
  decoder `0x24e80f0` and passes its result to `0x2dafd30`. The second
  wrapper at `0x2dd25f0` reads via `0x232be90` with `0x2455370`.
* Both paths use `0x26c75f0` for 2 through 20 rows. Longer inputs
  use separate GOT slots. The verifier records their destinations as
  external boundaries and makes no claim on either sort implementation.
* Both paths call `0x2318520` before comparing the resulting length with
  64. Each row is 96 bytes. The helper compares the first 16 and next
  four bytes, swaps the later matching row into the retained position,
  and compacts the remaining rows. The new implementation uses a stable
  key sort and this same last-wins closure. Up to 64 distinct keys take
  the deque path through `0x24d0960`. Larger maps use the two separate
  tree paths through `0x23abf60` and `0x23b6cc0`.
* By contrast the tag 0 vector callbacks at `0x2ce21cd` and `0x2ce225f`
  both select `0x2e3c0f0`. That 482-byte decoder calls `0x2cd7d90`
  twice. The tested signature wrappers differed in error propagation
  and extent. This path retains every signature in order.

## Compiled result and controls

The [probe](harness/probe.rs) compiles a snapshot of the fork's
[normalizer](harness/normalized.rs) with the two actual field types
of BlockSignature. Rust 1.95.0, edition 2021, ThinLTO, opt-level 3,
checked overflow, two codegen units and tikv-jemallocator 0.6.0 produce
**499/499 raw equal** bytes for the shared Vec::dedup_by specialization.
Its entire unmodified object section is in records.json. There are zero
relocations, calls or data references. The CIE, CFA program and FDE range
agree. Keeping the first row instead produces a 268-byte function.
The comparison covers only the duplicate handler. As a shared rust-alloc
helper it is supporting evidence outside this worker's registration scope.
No new window, parent byte match, layout identity or gate change.

The [Rust tests](../../../src/bincode-fork/tests/normalized_hash.rs) check
all truncations and 401 budgets on a duplicate fixture, both map positions,
a corrupt second-map marker, differing last address bytes, non-map tags,
and 0, 1, 2, 20, 21, 64, 65 and 66 distinct keys. The model has 32-byte
map containers and a 128-byte normalized greeting hash on the target
architecture. Storage offsets, allocation calls, drops and unwind cleanup
of the parent remain open. The Python controls reject shifted reads, a
swapped sort binding, wrong duplicate policy, altered body and bad CIE.

The [linked probe](linked/probe.rs) compiles the fork as a path dependency
under the same release profile. The driver uses edition 2021 and the fork
retains edition 2024. The wire and normalized bodies measured 1,943 and
2,462 bytes, respectively. Neither matches the 3,186-byte FDE.

A trial with the fork source based on `5b7fc0077e` reproduced the 499-byte
helper in the linked binary. The integrated checkout at `e30475def7`
also includes the octet flag module. With this packet applied, the linked
specialization has the same extent but agrees at only 263 of 499 bytes.
The first difference is the branch at offset 227. The control flow and
block order differ. No cause is assumed. The frozen probe supplies the
positive comparison. The additional live check reports the linked digest,
raw equality and sizes as the crate evolves. Neither linked result earns
a window.

## Offline reproduction

[Offline log](offline.log) from the verifier with a fresh target directory.
Use the cached locked dependencies and run from the repository root.

```sh
p=research/work-items/RE-005-ser-a-greeting-maps
python3 -B "$p/verify.py" --rebuild --crate
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests.test_serialization_a_greeting_maps_115
cargo +1.95.0 test --offline --locked --manifest-path src/bincode-fork/Cargo.toml
```
