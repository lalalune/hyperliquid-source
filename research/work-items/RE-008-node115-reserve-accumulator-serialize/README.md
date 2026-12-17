# RE-008: node #115 `ReserveAccumulator` MessagePack writers

Issue #3914, component `exchange`. Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
The binary is only read, never executed.

**Question:** what source produces the writers at `0x2d22840` and `0x2d22a10`, and their three copies?

**Result:** one derived `Serialize` gives both forms. All five windows (3,545 bytes) match with no difference
outside recorded relocations.

| Buffer | Bytes | Addresses |
| --- | ---: | --- |
| borrowed (`rmp_serde::to_vec_named`) | 457 | `0x2d22840`, `0x58de5a0` |
| owned (`Serializer<Vec<u8>>`) | 877 | `0x2d22a10`, `0x420eb90`, `0x58de950` |

## Source form

```rust
struct ReserveAccumulator { spot: Units, order_ntl: Notional, max_px: f64, ema: EmaTracker }
```

The struct derives `Serialize`. `Units` and `Notional` are newtypes over `u64`.

## Observations

- The two compiled bodies are unlinked compiler output. Operand fields are zero there; none is filled from
  the target. Each body is compared with all of its copies.
- In each copy a symbol selects one target address, and no two symbols share one. Field-name operands are
  checked against the target bytes.
- The target reads `spot` and `order_ntl` after writing their keys. Plain `u64` fields give 446 and 901 bytes.

## Inferences

- The type name and the `exchange` owner come from existing `struct ReserveAccumulator` windows, not from
  these bodies.
- The newtype names are ours. Defining them in the record crate gives the same bodies, so their home crate
  is unknown.

## Limits

- Calls to the `EmaTracker` writers (`0x2baf7f0`, `0x2baf330` and copies) are compared only as call targets.
  The `EmaTracker` in `harness/` is a stand-in.
- The harness sets `codegen-units = 16`. Without that line the owned form is 548 bytes. This does not show
  which setting the node build used.
- A third, 3-byte instance in the harness returns an error at once and is not compared.
- Linked placement and unwind tables are not compared. No gate changes.

## Reproduce

```sh
(cd research/work-items/RE-008-node115-reserve-accumulator-serialize && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-node115-reserve-accumulator-serialize/verify.py --rebuild
```

Six controls must fail: a flipped byte, a truncated body, a shifted target, a missing relocation, two swapped
writers and a changed field name.
