# RE-005: four size-counting frontier encoders in node #115, relocation-qualified (4 FDEs, 2,151 B)

- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed, never executed).
- Component: `serialization` (acceptance issue #3907, audit #3929). The identity gate stays false.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, `-Copt-level=3 -Coverflow-checks=yes
  -Csymbol-mangling-version=v0 -Clto=thin` (3 CGUs for `encoders` and `set_record`, 4 CGUs for `state_record`).

## Observations (offline.log)

| FDE | Bytes | Non-relocation bytes equal | Attribution | Encodes, with `SizeWriter` |
| --- | ---: | ---: | --- | --- |
| `0x2a01180` | 374 | 342/342 | first-party | three 0x810-byte chunk records (`u64`, `u64`, `[u8; 2048]`), byte-order varint (`0x29360e0`) |
| `0x24e82a0` | 530 | 510/510 | vendored | `VecDeque` of 0x60-byte `{[u8; 20], Signature}` entries (limb calls `0x2788050`, byte-order varint `0x29360e0`) |
| `0x542c500` | 719 | 687/687 | vendored | `{usize, BTreeSet<[u8; 20]>}` record (`varint_encode_usize` `0x5822b90`, inlined 20-byte keys) |
| `0x4e09dd0` | 528 | 480/480 | first-party | nine-field state record: `usize`, `Vec<Elem32>` (`0x542c500`), `Vec<Elem64>` (`0x5b56ac0`), `BTreeSet` (`0x542d860`), `Option<SmallOrLarge>` (`0x5201840`/`0x5828000`), nested tail `{BTreeSet, BTreeSet, usize, u8}` |

- The bodies are committed unlinked. Every one of the 21 call relocations reaches a registered window with the expected callee
  (or `0x542c500` of this packet), and every one of the 12 non-call relocations is a panic location or panic GOT slot.
  None is placed, so no raw-equal claim is made.
- Attribution: `0x24e82a0` and `0x542c500` encode generic container/record layouts of `bincode-fork` and are registered under
  `vendored-crates` without first-party credit, matching `RE-005-node115-serialization-signed-deque-encoders` and
  `RE-005-node115-serialization-address-set-encoders`. `0x2a01180` and `0x4e09dd0` encode node-specific record layouts and
  are registered as first-party `serialization` windows.
- Negative controls: forwarding the chunk result (`neg_three_chunks_fwd`), plain `VecDeque::iter` (`neg_deque_plain`),
  forwarding the number in the set record (`neg_set_plain_num`), flattening the nested tail in the state record
  (`neg_state_flat`), compiling `set_record` with 4 CGUs instead of 3, and corrupting a body byte are all rejected.

## Limits

- Type and field names are placeholders. The inner record encoders called by `0x4e09dd0` and the limb encoder called by
  `0x24e82a0` are stand-ins whose call interfaces match the separately registered target callees.
- The `peekable()` iterator adaptor in `0x24e82a0` is a build device that orders the deque slice cursors identically to the
  target without changing runtime behavior, matching `RE-005-node115-serialization-signed-deque-encoders`.

## Reproduce

```sh
P=research/work-items/RE-005-node115-serialization-size-frontier-wave1
python3 -B $P/rebuild.py --check
python3 -B $P/rebuild.py --rebuild
python3 -B $P/rebuild.py --negatives
python3 -B -m unittest -v tests.test_serialization_size_frontier_wave1_115
```
