# RE-001 #3914: chain_ext.rs LazyLock statics in .data against rebuilt code

- Component: l1-shared. Issue: #3914 (data and layouts).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: five data windows (160 B) registered, all raw-equal, with the initializer pointer recorded as a
  `.rela.dyn` RELATIVE field. No code window or gate change.

## Question

A scan of every rip-relative operand in the registered first-party l1-shared code windows found five `.data`
objects at `0x64fdb30..0x64fdbd0` that no data window covered. Each is 32 bytes: one RELATIVE word pointing at a
registered l1-shared initializer, 16 zero bytes and the word `3` at +24. That is the initial image of a
`std::sync::LazyLock<T, fn() -> T>` with a 24-byte `T`: the union of the function pointer and the value, then the
futex `Once` state, whose INCOMPLETE value is 3 in Rust 1.95 std.

## Result

| Static | Initializer (registered window) | Readers among registered windows | Raw-equal |
| --- | --- | --- | --- |
| `0x64fdb30` | `0x46e83c0` four-key `BTreeSet<[u8; 20]>` (set2) | `0x46e7ec0`, `0x46f3fc0` (l1-shared) | yes |
| `0x64fdb50` | `0x46e7ff0` (set1) | `0x46f3fc0` (l1-shared) | yes |
| `0x64fdb70` | `0x46e87c0` (set3) | `0x46f3fc0` (l1-shared) | yes |
| `0x64fdb90` | `0x46e7ec0` tag-3 extended set | `0x3c35a10`, `0x3c377b0`, `0x46f40b0` (staking) | yes |
| `0x64fdbb0` | `0x46e8b90` gated set | none registered | yes |

[statics.py](statics.py) builds [probe-src](probe-src) with rustc 1.95.0 (`opt-level=3`), takes each
`.data.<NAME>` input section (32 bytes, alignment 8, one `R_X86_64_64` at offset 0 to the probe initializer) into
[probe.bin](probe.bin) and compares it with #115. The #115 field at offset 0 is zero in the file and carries a
RELATIVE relocation whose addend is the initializer; [records.json](records.json) records it, and `--verify` checks
that the addend is the start of the named registered l1-shared code window. All 32 bytes of each object are equal.

## Observations, inferences, unknowns

- Observed: the bytes, the single RELATIVE slot per object, the addends, and which registered windows load each
  address (rip-relative operands only).
- Inferred: the type is `LazyLock<BTreeSet<[u8; 20]>>`. The initializers build `BTreeSet<[u8; 20]>` (their window
  labels and `src/l1-shared/src/chain_ext.rs`). Any 24-byte, 8-aligned `T` gives the same initial image, so the
  bytes alone do not prove the element type.
- Owner: l1-shared, because the initializer of every object is a registered l1-shared window and
  `src/l1-shared/src/chain_ext.rs` (RE-015-node115-chain-set-selectors) places all five statics there. The readers
  of `0x64fdb90` are registered under staking; that is a caller fact, not the declaring file.
- Unknown: the order of the statics in `.data` is not compared, and the probe names are not the original
  identifiers.

## Controls

Flipping the `Once` state byte in each probe body makes it differ from #115: 5 of 5 rejected.

## Reproduce

```sh
python3 research/work-items/RE-001-i3914-l1-shared-lazy-statics/statics.py --verify
python3 tests/test_l1_shared_lazy_statics_115.py
```

The full command log, including the scan and the probe build, is in [offline.log](offline.log).
