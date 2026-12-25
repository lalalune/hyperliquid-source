# RE-012 #3927, dec24 wave 3: drop glue of the node startup record with two more payloads (4 FDEs, 3,096 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Component `node-runtime`, inventory set C. No gate changes. The captured binary is parsed, never run.
- Result: every byte outside the relocation fields is equal over the complete `.eh_frame` FDE at each address.

| Key | #115 starts | Bytes | Compiled function |
| --- | --- | ---: | --- |
| `txs` | `0x2a9e9b0`, `0x2c8b790` | 679 | drop glue of `S<3, Txs>` |
| `peers` | `0x2aa6610`, `0x2c90dc0` | 869 | drop glue of `S<1, Peers>` |

Both are drop glue, tagged `rust-core` as in RE-001. Neither is first-party credit.

## Prior work used

- [RE-002-node115-rust-core-p04-drops](../RE-002-node115-rust-core-p04-drops/README.md) matched the outer record with
  two other payloads (`0x2aa2510`, `0x2aa5eb0`) and listed `0x2a9e9b0` / `0x2c8b790` as not matched. The Mutex around
  the payload comes from there: it explains why the payload is dropped first but placed last.
- [RE-001-i11390-p03-l1map-tx-set-drop](../RE-001-i11390-p03-l1map-tx-set-drop/README.md) matched `0x24ac510`, a drop of
  the same map and set. It calls the same slice and map glue (`0x24abbb0`, `0x24758e0`).
- `Stamp` has the field shapes of `A97` (`0x2ac80c0`) in RE-001-node115-foundation-drop-layouts.

## Observed

- Drop order in both: payload, String, a 40-byte value (`0x64e1088` through the GOT), two 680-byte values
  (`0x2a931a0`), then the optional record whose None is nanoseconds = 1,000,000,000.
- `txs`: payload at +0x6c0. A niche-encoded enum holds a VecDeque of 40-byte rows or a BTreeMap at +0x6c8; a second
  B-tree is at +0x6e0. The String is at +0x20.
- `peers`: payload at +0x6b0. A String, then an enum at +0x6c8 with a VecDeque of 40-byte rows (String at row +8) or a
  BTreeMap with 32-byte values (String at value +0), then an optional thin boxed error at +0x700. The String of the
  outer record is at +0x10, so its leading part is 16 bytes shorter than in `txs`.

## Inferred, not established

- All names are ours, except that `L1Map` follows the prior packet. Leaves are opaque stand-ins of the right size.
- The leading words need a niche to stay in front. Their real types are unknown.
- `std::sync::Mutex` is only a layout stand-in for eight bytes of lock state before the payload with no visible niche.

## Lead, not matched: the constructor of this record

Nine open FDEs are one generic constructor (12,445 bytes): `0x25034f0`, `0x2503a40`, `0x2504010`, `0x2504590`,
`0x2504af0`, `0x2505040`, `0x25055d0`, `0x567bd50` and `0x567c260`. No window is claimed for them.

Observed in `0x2504590`:

- Arguments: result, value pointer, name pointer, name length, caller location.
- Order: two absent 32-byte limits go to the stack; the value goes behind a zero word; the name is copied; the byte
  behind `0x64e5bf8` is loaded; a second name copy goes to `0x154c700` with the location; the limits are cloned;
  `0x47721f0` builds the 680-byte read record (mode 1, clones) and then the write record (mode 0, originals).
- Offsets: 0 (absent), name +0x10, nanoseconds +0x128 (absent), id +0x130, read +0x158, write +0x400, value +0x6b0,
  then the byte as a flag after the value. This agrees with `S<1, P>` above, and `0x47721f0` is registered as the
  profiled read/write lock factory, so the wrapper is probably that lock and not a `std::sync::Mutex`.
- Value sizes by the flag offset: 8, 0x68, 0x38, 0x28, 0x18, 0x80, 0x40, 0x470 and 0x40 bytes, in the order above.

A model with these facts reaches an instruction ratio of about 0.84 for the first seven. Two differences remain: #115
tests the large map variant before the absent limit, and it moves the leading fields through a temporary (a 44-byte
copy at +0x12c that includes padding). Modelling the limits as one three-variant enum is worse (0.81).

## Checks

`verify.py` checks the target digest, that each window is one complete FDE, equality outside relocation fields, that
each direct call lands on an FDE start or in the PLT, that referents and destinations correspond one to one, and the
address of `_rjem_sdallocx` and `_Unwind_Resume`. `--rebuild` makes two offline builds, each with an empty
`CARGO_HOME`, and requires the committed bodies. It also compares unwind records: `txs` is equal, and the two
`peers` records differ only in object-end padding. `--self-test` rejects one flipped bit at every byte outside the
relocation fields plus six structural corruptions per window. Output: [offline.log](offline.log).

`bodies.bin` keeps relocation fields zero. Their destinations in `records.json` are decoded from #115 operands, so
they are observations, not output of the build. The harness has no dependency outside this packet.

    python3 research/work-items/RE-012-i3927-node-runtime-dec24-wave3/verify.py --rebuild --self-test
    python3 -m unittest tests.test_node_runtime_i3927_dec24_wave3_115
