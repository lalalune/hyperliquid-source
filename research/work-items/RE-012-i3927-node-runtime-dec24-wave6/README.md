# RE-012 #3927, dec24 wave 6: MessagePack encoders of the replica stream message (2 FDEs, 1,182 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Component `node-runtime`, inventory set C. No gate changes. The captured binary is parsed, never run.
- Result: every byte outside the relocation fields is equal over the complete `.eh_frame` FDE at each address, and the
  unwind records are equal.

| Key | #115 start | Bytes | Compiled function |
| --- | --- | ---: | --- |
| `resps` | `0x4d6d450` | 354 | derived `Serialize` of the enum with variants `Full` and `Hash` |
| `message` | `0x4d6d890` | 828 | derived `Serialize` of `{abci_block, resps, height}`, with the six-field block inlined |

Both are registered as first-party. They are derived impls whose field and variant names are Hyperliquid's own, and the
only caller chain starts at `0x4e09ab0`, whose panic location is `node/src/stream_msg.rs`. This follows the rule used
for the sibling encoder `0x4d93030`. The library functions they call are separate windows and are not claimed here.

## Observed

- Message layout: bundle list +0, round +0x18, parent round +0x20, hardfork version +0x28 and round +0x30, time +0x38
  (12 bytes), proposer +0x44 (20 bytes), optional resps +0x58 (tag 2 is None), height +0x80.
- `Hash` holds 32 bytes, written as a 0x-prefixed hex string through impl-serde with a 66-byte buffer and no trimming.
  `Full` holds a list, passed by pointer and length to `0x531bff0`, which stays open (56-byte entries).
- Map or array form is chosen at run time from the serializer's flag at +0xb.
- `round` and `parent_round` are loaded after their key is written, `height` before. With plain integers the build has
  another register assignment and differs. With a newtype around the two rounds it is equal.

## Inferred, not established

- That the rounds are a newtype follows from that comparison. Its name, and the names of the structs, are ours.
- The list entries are opaque words of the right size. The byte buffer reports a failed reservation as an
  out-of-memory I/O error, as `RE-001-node115-state-reply-fields` found. Its real type is unknown.
- A second struct in the harness uses the hardfork and proposer fields, so that their writers stay out of line.

## Checks

`verify.py` checks the target digest, that each window is one complete FDE, equality outside relocation fields, that
each direct call lands on an FDE start or in the PLT, that referents and destinations correspond one to one, and that
the string operands read the expected names in #115, in order. `--rebuild` makes two offline builds, each with an empty
`CARGO_HOME`, and requires the committed bodies. It also compares the unwind records. `--self-test` rejects one flipped
bit at every byte outside the relocation fields plus six structural corruptions per window. See
[offline.log](offline.log).

`bodies.bin` keeps relocation fields zero. Their destinations in `records.json` are decoded from #115 operands, so
they are observations, not output of the build. Every dependency is a path to a crate already vendored under `src/`
(rmp 0.8.14, rmp-serde 1.3.0, serde 1.0.229, impl-serde 0.4.0, chrono 0.4.38). The lockfile has no registry entry.

    python3 research/work-items/RE-012-i3927-node-runtime-dec24-wave6/verify.py --rebuild --self-test
    python3 -m unittest tests.test_node_runtime_i3927_dec24_wave6_115
