# RE-006 #3911 · Blind relocation placement of 22 transport windows

- Component: `transport`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation. The windows were already registered as equal outside relocations. This packet places the
  relocations. It changes no registry entry and no gate; the upgrade is ready for the owner of the shard.

## Result

22 windows, 6,110 bytes, equal #115 in every byte after placement ([records.json](records.json), [placed.bin](placed.bin)).

| Harness | Function | Windows |
| --- | --- | --- |
| `shared-encode` | encode wrapper of `tcp/write.rs`, 383 bytes | `0x5860f30 0x5861230 0x58613b0 0x5861530 0x58616b0 0x5861830 0x5861b30 0x5861cb0` |
| `timed-decode` | timed decode of `tcp/typed.rs` | `0x58606f0 0x5860830 0x5860970 0x5860a90 0x5860bb0 0x5860cd0 0x5860e10` |
| `connect` | length-limited `Debug`, 120 bytes | `0x5829720 0x58297a0 0x58298a0 0x5829a20 0x582a2a0` |
| `greeting-two-pass` | two-pass greeting encoder | `0x232b9b0` |
| `channel-error` | `Display` of the channel error | `0x4775560` |

[Wave 4](../RE-006-node115-transport-4of4-dec24-raw-equal-wave4/README.md) left the first three rows open: the message
types are unknown, so a compiled callee cannot be found by its code.

## Method

The windows are `0xCC` in the image used for the lookups of [deep.py](../RE-009-node115-storage-4of4-dec24-raw-equal-wave3/deep.py).
[alone.py](alone.py) adds the rule `sole`:

- The linker keeps a function only if something refers to it. A function that no pointer names and no code outside the
  window refers to is therefore called by the window. Only the placed window is left out for this list.
- Functions that other fields already name are taken off it. In 14 windows one function and one open symbol are left.
- In the seven timed decoders two are left. The registry names one of them `maybe_block_in_place`, and so does the
  symbol. The other is the drop of the result, by elimination.

| Rule | Fields |
| --- | ---: |
| `content` | 190 |
| `unanimous` | 30 |
| `sole` | 28 |
| `sibling` | 26 |

The control run checks that with no window left out every function outside the C libraries has a reference.

[harness/timed-decode](harness/timed-decode) is a new Cargo root for the unchanged sources of RE-012-node115-timed-decode,
whose own lock file names a registry. The other harnesses are those of the unwind packets.

## Limits

- `sibling` is a heuristic that assumes one copy per codegen unit, and `unanimous` holds only for the functions that could
  be read. The windows were kept because they came out equal.
- `build_mode::ARGUMENTS` at 0x64f01c0 (RE-001-node115-foundation-build-mode) is an input. It fills 45 fields of the
  encode wrappers and timed decoders, which the output counts as `content`.
- `sole` finds which function a window calls. It does not show the message type, and the compiled callees are stand-ins.
- The wrappers all have the same code, as do the 282-byte decoders and the `Debug` functions. Only callees tell them apart.

## Not placed

`0x58299a0 0x5829b20 0x5829c20`: other code also refers to their `Debug` callee, so the rule does not apply.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-raw-equal-wave5
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # 5 harnesses twice, about three minutes
    python3 -m unittest tests/test_transport_4of4_dec24_raw_equal_wave5_115.py

[offline.log](offline.log) is the output of the second command.
