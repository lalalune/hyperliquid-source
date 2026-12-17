# RE-010 #3914: byte identity of the node #115 block-start functions `0x2bdf270` and `0x5483850`

Component `l1-shared` (issue #3914, gate `identity`). Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The binary is never executed.

## Result

One probe (rustc 1.95.0, opt-level 3, ThinLTO, overflow checks; only dependencies vendored in this repository)
rebuilds both complete FDEs in every non-relocation byte: 3,137 of 3,137, with 304 bytes masked in 76 four-byte fields.
Two builds have identical `.text`.

| FDE | Bytes | Non-relocation bytes | Fields | Probe function |
| --- | ---: | ---: | ---: | --- |
| `0x2bdf270..0x2bdf8ee` | 1,662 | 1,514 | 37 | `State::begin_block` |
| `0x5483850..0x5483f43` | 1,779 | 1,623 | 39 | `step_block`, with the same body inlined |

## Observations

- If the new time is later than the stored time (+0x60), the stored time moves to +0x6c and the new one replaces it. An
  equal or earlier time leaves both alone. Height (+0x28) adds one and saturates. The round goes to +0x30, +0xe08, +0xf28.
- `l1/src/simulate_panic.rs:10:13` is a bare `panic!()` ("explicit panic"). It fires when the record at +0x39a8 is
  present and on, its height equals the new height, and the byte at +0xb9a is not 3.
- The time in milliseconds, floored at zero, is divided by the word at +0x4198. Only a quotient above the one at +0x41a0
  is stored, and only then does the timed work run. There is no zero-divisor check.
- The work is a closure over the state, the new time, the time before the update and the last argument. Its duration is
  recorded under the name `begin_block` (both settings 0.05) at `base/src/bucket_guard.rs:118:21`.
- The word pair at +0 is cleared before the work and set to `Some(0)` after it.
- `0x5483850` then asks `0x64e4f00`'s function for 328-byte rows from +0x40c0 at the stored time, maps each row with the
  state and collects the results.

## Inferences (needed for byte equality)

- The panic record is an `Option` of a struct with a `bool`, so `None` sits in the `bool`'s spare values. The target tests
  bit 0 only; a plain `bool` field compiles to a comparison with zero.
- The chain byte is read through a reference, after the other two tests.
- The row iterator is made in a helper, and the mapped collection in a method of its own. Written directly in the caller,
  the iterator gets a separate 40-byte stack slot.
- Field and type names, padding and the meaning of the chain tag are ours.

## Limits

- Opaque callees, compared only at the call boundary: the timed closures `0x2bdf8f0` and `0x54b66b0` (stand-in bodies),
  the in-place collection `0x5b30f30`, the schedule lookup, and observer creation and recording.
- `or_insert_with` at `0x26d4660` and `0x51eaff0` is matched by `RE-001-node115-foundation-bucket-run`. This probe's copy
  differs, because its observer constructor is a stand-in.
- `probe/lock` is our one-byte mutex with parking_lot's call shape, not parking_lot itself.
- Allocator, lock, panic and `Once` slots are pinned by address; the target has no symbols to confirm those names.
- The sibling `0x5483f50` (1,811 B) also stores a height and time at +0x1310. The best rebuild has the right size but two
  time stores in the opposite order. It is not claimed.

## Reproduce

```
python3 research/work-items/RE-010-node115-begin-block-identity/verify.py
```

One flipped bit at every 61st unmasked byte must be rejected (52 controls). `--write` regenerates `records.json` and
`body.bin`; without it the run fails on drift.
