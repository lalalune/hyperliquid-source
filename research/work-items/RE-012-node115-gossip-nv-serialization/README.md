# RE-012 · Which serializers does the NV mempool writer reach?

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The runtime owns the record. The signature and library routines are shared.

## Evidence

Change types: non-ui

Proof of change: [The receiver](../../../src/node-runtime/src/peer_sync/mempool.rs)
now retains the hash and address as byte arrays and each signature integer
as four least-significant-first words. Previously it stored formatted
strings. [The serializer](../../../src/node-runtime/src/peer_sync/mempool/record.rs)
borrows the action slice, writes optional fields in observed order and
converts fixed-width and minimal-width values only at the JSON boundary.
The public interface and publication order are unchanged.

Test results: On the base and local changes identified in the
[offline log](validation.txt), two offline builds each passed 33 linked
tests. The [receiver test](../../../src/node-runtime/tests/nv_bootstrap/mempool.rs)
reproduced 140 lines for 359 inputs and attempted all 359 publications.
The [application test](../../../src/hl-node/tests/gossip_batch/worker.rs)
checks 14 additional inputs and two corruptions. The static replay
rechecked 18 changed-instruction controls. The [separate field tests](cases.rs)
exercise width, limb order, zero, maximum expiry, absent options and
empty, single and multiple elements.

Runtime logs: [Local commands and results](validation.txt),
[ELF comparisons, helper bindings and mismatches](records.json),
[unmodified source sections](rebuilt.hex). The full repository run had
failures. Only reconstructed code and offline test fixtures ran. The
captured executable was read as data. No keys, public networking or
chain operations were used.

## Caller chain and field layout

The [receiver observations](../RE-012-node115-gossip-nv-mempool/README.md)
anchor the successful branch at 0x5a88864. It calls 0x4e3eaa0, which calls
0x50e6760 at 0x4e3ec13. The call at 0x50e67fc reaches 0x5a80250. The first
key points at `tx_hash` and its field passes 32 bytes to 0x4e1c250. The
second key points at `signed_actions`. Its field loads a pointer and
count at offsets 0 and 8 and takes steps of 360 bytes. Both first and
subsequent elements reach 0x5923350. The adjacent
[consensus specialization](../RE-008-node115-consensus-bundle-fields/README.md)
at 0x5090810 has a different address and a different container.

The first field of 0x5923350 takes the signature at +256 through a tail
jump at 0x5077f5a. The signature selects offsets 0, 32 and 64 for
`r`, `s` and `v`. The first two values reach 0x508a4f0, which reverses
the four words, byte swaps each word and supplies 32 bytes and a
66-byte output buffer to 0x4e1c600. There the zero case uses `0x0`.
The nonzero case reaches 0x2eabb50 with trimming enabled via slot
0x64e4d08. The 20-byte vault field reaches the same fixed-width path
as the hash. The optional expiry field calls a separate decimal
formatter at 0x5079758. The field writer can emit null in isolation.
The observed signed-action parent omits absent fields before that call.

## Whole-function comparisons

| ELF start | Boundary | Equal raw bytes | Four-byte RELAs | Registration |
| --- | --- | ---: | ---: | --- |
| 0x53d6fd0 | Signature | 293/326 | 9 | Shared first-party base |
| 0x5073b20 | Transaction hash | 399/430 | 9 | Dependency |
| 0x5072c50 | Optional vault address | 476/510 | 10 | Dependency |
| 0x508a4f0 | Signature integer | 448/479 | 9 | Dependency |
| 0x5091960 | Borrowed action slice | 612/654 | 13 | Dependency |
| 0x4e1c600 | Unsigned hex | 299/330 | 9 | Dependency |
| 0x595a3b0 | Expiry decimal | 298/322 | 7 | Dependency |
| 0x5a80250 | NV record | 254/281 | 7 | Already registered |
| 0x4e1c250 | Fixed hex | 237/260 | 7 | Already registered |

Of the 3,051 newly registered bytes, 2,825 agree raw and all 2,787
outside 66 RELAs agree. [The checker](verify.py) requires complete Rust
FUNC and target FDE extents. It checks the linked destinations for every
PC32, PLT32 and GOTPCREL with addend −4, including relative GOT entries,
literal bytes, digit pairs, panic locations and source paths. Applying
the target displacements to a temporary copy reproduces all nine bodies.
A single-bit change at each of the 3,592 positions must fail either
instruction comparison or destination validation. The raw source bytes
remain unchanged. The runtime subtotal and full-scope gates are unchanged.

## Scope and negative results

* [The ThinLTO probe](probe.rs) imports the actual runtime source. The
  240-byte action is a layout fixture. Its serializer is outside this
  comparison. The full signed-action serializer produced 453 bytes for
  445 in the ELF. The optional tests and address calculations differ.
  The untouched dependency probe for expiry produced 576 bytes for
  569. Neither receives credit. The record and signature use a PIC
  shared-library probe. The initial PIE shared-library link failed on
  TLS relocations.
* [Field comparisons](fields.rs) reuse the offline
  [RE-008 build inputs](../RE-008-node115-consensus-number-fields/README.md)
  with serde 1.0.229, serde_json 1.0.154, impl-serde 0.4.0 and itoa
  1.0.11. Only the comparison uses the latter two pinned releases.
  The 360-byte action in this build checks the iteration stride and
  call boundary. These separate builds give no identity credit to the
  integrated field implementations. Nine integrated field extents
  differ and are retained in the records. In particular the runtime
  uses its own hexadecimal formatter and its locked itoa release.
* The linked displacements establish destination bindings for this
  selection. Transitive helper bodies, data placement, complete action
  decoding, startup and end-to-end linked identity remain open.

## Reproduce

Use rustc 1.95.0 and the offline crate cache for the pinned comparison
dependencies and allocator. The build accepts `DEPS_DIR` for an existing
release directory built from the same allocator lock. Run at the root.

```sh
p=research/work-items/RE-012-node115-gossip-nv-serialization
d=work/runtime-gossip-115
python3 -B "$p/../RE-012-node115-gossip-nv-mempool/verify.py"
for n in 102 103; do bash "$p/build.sh" "$d/build$n"; done
python3 -B "$p/verify.py" "$d/build102" "$d/build103"
bash "$p/link.sh" "$d"
make reproduce
make verify catalogue-check
```
