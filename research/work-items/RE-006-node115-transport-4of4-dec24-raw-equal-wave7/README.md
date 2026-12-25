# RE-006 #3911 · Blind relocation placement of 15 transport windows

- Component: `transport`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation. The windows were already registered as equal outside relocations. This packet places the
  relocations. It changes no registry entry and no gate; the upgrade is ready for the owner of the shard.

## Result

Fifteen windows, 4,430 bytes, equal #115 in every byte after placement ([records.json](records.json),
[placed.bin](placed.bin)).

| Windows | Bytes | Function | Harness |
| --- | ---: | --- | --- |
| `0x2a9dcd0` | 313 | drop of the node port accept future | `accept` |
| `0x2aaece0` `0x2c8a330` | 288, 711 | drops of the gossip RPC sleep-retry and exchange futures | `request-polls` |
| `0x5958200` `0x5a4aa40` | 365, 283 | drops of a frame read future and of a sleep-retry future | `request-inlined` |
| `0x5b270c0` | 255 | drop of the `Stream` body write future | `connect` |
| `0x2c7ca40` `0x2cd3e80` `0x57d12a0` `0x5aa85a0` | 253 each | `Debug` of the TCP greeting, by value and by reference | `greeting-debug` |
| `0x154f790` `0x4770830` | 182 each | drop of the optional daily record writer | `ip-pool` |
| `0x5a5ba50` | 123 | drop of the forwarder's captured state | `forward-capture` |
| `0x4783f20` `0x50df4c0` | 518, 198 | `AlertConfig` JSON writer and its error closure | `alert-save` |

## Method

The windows are `0xCC` in the image used for the lookups of [deep.py](../RE-009-node115-storage-4of4-dec24-raw-equal-wave3/deep.py).
[ranges.py](ranges.py) adds three rules, described in its first lines:

- `named` takes the functions for which other packets registered the Rust symbol of the callee
  ([names.json](names.json)). Four callee kinds that other packets identify in words are listed as `INPUTS` in
  [verify.py](verify.py). They were found outside the windows and are inputs, not results.
- `range` and `beside` choose between equal copies of a constant by what the linker put around them.

The harnesses are those of the four unwind packets named in [verify.py](verify.py). No lock file names a registry.

## Limits

- Of 166 fields, 98 follow from `content` or `witness` alone. The rules `named`, `range`, `beside`, `near` and `sibling`
  assume link order when several equal copies exist. Every window here has at least one such field. They were kept because
  the whole body came out equal; a single wrong choice would show as a difference.
- `0x50df4c0` has the code of a second compiled closure. The message it names, ` savep `, selects the right one. That text
  was read from #115.
- The types are stand-ins where the unwind packets say so. Nothing new is claimed about their names.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-raw-equal-wave7
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # 8 harnesses twice, about ten minutes
    python3 -B $p/ranges.py                         # names.json against the registry
    python3 -m unittest tests/test_transport_4of4_dec24_raw_equal_wave7_115.py

[offline.log](offline.log) is the output of the second command.
