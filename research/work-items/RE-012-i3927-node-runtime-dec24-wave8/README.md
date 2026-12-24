# RE-012 #3927, dec24 wave 8: two filtered collects over the small-or-large map (3 FDEs, 1,311 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Component `node-runtime` by caller. No gate changes. The captured binary is parsed, never run.
- Result: every byte outside the relocation fields is equal over the complete `.eh_frame` FDE at each address.

| Key | #115 start | Bytes | Dependency | Compiled function |
| --- | --- | ---: | --- | --- |
| `rows` | `0x5b74af0` | 410 | `rust-alloc` | `Vec::from_iter` over map rows whose one-byte field equals a given value |
| `keys` | `0x5acc1a0` | 463 | `rust-alloc` | `Vec::from_iter` over 20-byte map keys that are not in a set |
| `find` | `0x54403d0` | 438 | `rust-core` | the `Map::try_fold` that `keys` calls for each next key |

These are standard library functions instantiated for node types, so none of them is first-party credit.

## Observed

- `rows` yields (key reference, mutable value reference) pairs. The byte compared is at +0xa4 of a 168-byte value; the
  key is 8 bytes. The mutable map iterator is `0x4e1a100`, registered as `L1Map::IterMut::next` with those sizes.
- `keys` reads 24-byte rows with a 20-byte key and copies the key. `find` searches a B-tree set of 20-byte keys at
  +0x20 of a captured record. A key that is found is skipped; a missing one is returned. With the test the other way
  round the build differs in block order.
- `keys` has one caller, `0x4fc62e0`, matched earlier in `RE-012-node115-node-runtime-profiled-locks-wave34` with an
  opaque stand-in for this call. So that read returns the map keys absent from the set. That packet models the
  condition as a comparison with the row value; this body shows a set lookup by key instead.

## Inferred, not established

- Type names other than `L1Map` are ours. The set could also be a map without values; the code is the same.
- What the 20-byte keys and the one-byte field mean is unknown.
- Four codegen units are a build condition. With six or more, `find` is imported into `keys`; `rows` and `find` match
  at all counts tried from 3 to 256.

## Lead without credit

`0x5964590` (377 B) is tokio's `broadcast::channel`: both assertion texts are its own, and the slot buffer builder
`0x4e00a30` and drop `0x594de60` are registered. A layout model with a parking_lot byte lock and `T: ?Sized` last
reproduces it except that the block for a failed allocation comes before the two assertion blocks in #115 and after
them in the model, and #115 zeroes the lock's padding.

## Checks

`verify.py` checks the target digest, that each window is one complete FDE, equality outside relocation fields, that
each direct call lands on an FDE start or in the PLT, that referents and destinations correspond one to one, and the
address of `_rjem_sdallocx` and `_Unwind_Resume`. `--rebuild` makes two offline builds, each with an empty
`CARGO_HOME`, and requires the committed bodies. It also compares the unwind records; the verdicts are in
[offline.log](offline.log). `--self-test` rejects one flipped bit at every byte outside the relocation fields plus six
structural corruptions per window.

`bodies.bin` keeps relocation fields zero. Their destinations in `records.json` are decoded from #115 operands, so
they are observations, not output of the build. The harness has no dependency.

    python3 research/work-items/RE-012-i3927-node-runtime-dec24-wave8/verify.py --rebuild --self-test
    python3 -m unittest tests.test_node_runtime_i3927_dec24_wave8_115
