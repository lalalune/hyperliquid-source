# RE-001 #3906 · Default support for a global vote at 0x2421da0

Foundation utilities, Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `73554a0fc5dfef8d45202e6e06b6f009c626c443`. New MIT probe and evidence.
Does a vacant entry create two empty support maps while an occupied entry returns its existing value?

## Observations

The [location packet](../RE-001-node115-loc-edge-2421f2d/) identified the panic site and
the [exchange packet](../RE-010-node115-exchange-global-vote/) identified the caller.
This FDE had no registered comparison. The call at ELF VA 0x28b1477 follows the
0x2dbb700 lookup at 0x28b146a. The complete .text FDE is [0x2421da0, 0x2421f3f),
file offsets [0x2420da0, 0x2420f3f). Its CIE and the FDE range, augmentation and CFA
instructions equal those in the compiled object. The CIE reference and initial PC
are placement fields, checked through their targets. There is no LSDA here.

* The word at RDI equal to 0x87 skips construction. A nonzero pointer at +8
  gives the base for 64-byte values indexed by the word at +24. Otherwise
  +16 supplies the ring and +24 its logical index.
* At 0x2421dd7 the vacant path writes two groups of four words (0, 1, 0, 0).
  For tag 0x86 it copies 240 bytes from +8, appends the 64-byte value and
  calls 0x24ba4d0 with the ring and index from +248 and +256. Otherwise it
  copies the 272-byte tree entry before the call to 0x26d93a0.
* The ring return checks index below length, adds head, subtracts capacity
  on wrap and returns buffer + 304 × physical index + 240. An invalid index
  reaches 0x2421f26. The message at 0x5ee15f and Location at 0x642faf0 match
  the source message and remapped path, line 64, column 17.

## Implementation and comparison

[vote.rs](vote.rs) uses the existing [entry implementation](../RE-001-node115-foundation-l1map-insert-inlined/src/l1_map/entry.rs)
and [L1Map](../../../src/node115-base/src/l1_map.rs). The vote enum is a 240-byte
layout and destructor model, with the last discriminant chosen to test the observed
niches. The value model uses two maps to unit, so the address and key rows have
alignment one. The caller motivates these two widths. The empty state alone cannot
distinguish byte-aligned element types or their order. The Rust tree adapter calls
the standard library and keeps insertion out of line. Its body is outside the comparison.

[Offline log](offline.log) and [machine-readable record](census.json) cover one
FDE, zero raw-equal windows, one relocation-qualified and zero unmatched selected
windows. Two fresh four-CGU builds give identical 415-byte symbols, 390 bytes
equal raw, 387/387 equal outside seven four-byte fields. The one-CGU negative
control gives 390 bytes total and omits the tree-entry copy. No cropping or padding.
Each relocation comes from the object with addend -4. The checker separately
validates its signed target displacement. Field offsets from the function start are

| Offset | ELF relocation | Target |
|---|---|---|
| 0x8f, 0xf1 | GOTPCREL | 0x64df508 memcpy import |
| 0xd0 | PLT32 | 0x24ba4d0 deque insertion |
| 0x101 | PLT32 | 0x26d93a0 tree insertion |
| 0x189, 0x190 | PC32 | message and Location above |
| 0x19b | GOTPCREL | 0x64df770 resolves to 0x1680bd0 expect_failed |

The test suite covers a wrapped slot, reuse in both backends, insertion and the
exclusive length boundary. The checker rejects a truncated or extended extent
and a low-bit mutation at every byte, including every displacement byte.

## Reproduce

From the repository root on Linux x86-64 with Python, pyelftools and rustc 1.95.0,
run the following. Only the newly compiled offline Rust tests execute. The
probe uses the sysroot directly. The log includes all rustc options and input hashes.

```sh
d=research/work-items/RE-001-foundation-vote-entry
python3 -B "$d/census.py"
rustc +1.95.0 --edition 2024 --test "$d/vote.rs" -o work/votetests
work/votetests --test-threads=1
objdump -d -Mintel --start-address=0x2421da0 --stop-address=0x2421f3f artifacts/node/115/hl-node
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

To regenerate use `python3 -B "$d/census.py" --write`, then `python3 -B "$d/register.py"`
and `make catalogue`. Registration uses register_census_delta across all windows and
runs shard_byte_windows on only the foundation shard and the new row in scratch space.

## Limits

No gate change. The two insertion helpers and expect_failed have separate registry
entries. No helper or twin credit here. The probe does not establish those bodies'
identity, full key variants, inner map types, import implementation, linked placement,
or whole-component unwind, data and vtable closure. No vtable call was observed
in this FDE. Next compare the occupied replacement at 0x2421010, whose initial
single-CGU model forwarded the tree return directly to the output (475 bytes
versus 507 in the target). It is excluded from this result.
