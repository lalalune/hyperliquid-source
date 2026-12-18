# RE-010 · #3914 · Identifying the borrowed serializer after relinking

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `4bcc754a839034ddd665f940ac4e2a7910a9d759`. Static data only.

The previous replay failed on movement outside direct call operands. It also
chose the lowest-address 369-byte MainAgent instance. In this build that is
the wrong one. Both pass the instruction comparison. Only one reaches the
same four helper functions as ExtraAgent, as the node does.

| Writer in this build | Map / array / string / newtype probe VAs |
| --- | --- |
| MainAgent 0x306d0 | 0x2d980 / 0x2dd10 / 0x2e590 / 0x2ee20 |
| MainAgent 0x30850 | 0x2dbd0 / 0x2df60 / 0x2e210 / 0x2f090 |
| ExtraAgent 0x309d0 | 0x2dbd0 / 0x2df60 / 0x2e210 / 0x2f090 |
| Both node FDEs | 0x3d4f6d0 / 0x3d50270 / 0x41c6110 / 0x41a0380 |

The harness calls the two MainAgent instances at 0x2fc07 and 0x2fd0c,
in `to_vec_named` then `write_named` order. The latter shares the helpers
of the sole matching ExtraAgent instance called at 0x301ef. The selector
requires a unique match on the full direct call targets, names and sizes.
It checks all three wrappers and their helper FDE extents. The other
MainAgent instance's map, array and string helpers are 589, 589 and 843
bytes, vs the borrowed 308, 308 and 446. Newtype size alone (621) cannot
discriminate.

The node's named path conditionally writes `n` for nonempty ExtraAgent
names, then `v` for a present time and `a` for the address. The four-byte
`Time` name excludes the ten-byte extension branch at 0x41a038a. Both
address writes pass a 20-byte slice and 42-byte scratch via the same
RELATIVE slot 0x64e4d08 to 0x2eabb50. The four decoded callers and the
helper FDEs appear in [offline.log](offline.log).

## Two distinct comparisons

* The original body, report and registry pins remain unchanged. The entire
  report must reconstruct, including the original 15 and 17 negative counts.
  The selected fresh bodies match 329/369 and 428/474 raw node bytes,
  329/329 and 422/422 outside the existing fields.
* The second link uses `cargo +1.95.0 rustc` on the bin with `-C save-temps`
  and must produce the identical executable as the ordinary locked release
  build. Its post-ThinLTO ELF objects verify offsets, addends, complete
  callee symbols and literal data. The two fresh GOT fields are GOTPCREL
  (9). The historical records used GOTPCRELX (41) for these four-byte
  locations. That label is preserved only in the archived comparison.
  The historical objects are unavailable, so their relocation types and
  the node's original object types remain unresolved.

Against the stored bodies the literal displacements moved by -416 and -32,
and the GOT displacements by +128 and +512, respectively. The replay checks
each linked address, the original literal spacing within each wrapper,
common destinations across wrappers, exact .rodata bytes, .got membership,
a unique RELATIVE entry at the slot and the full hex helper path and size.
Unaccounted changes still fail. No helper equivalence or credit change.

## Offline replay

Use the repository root with Rust 1.95.0 and the vendored dependencies.
The existing linked replay controls retain their original failure checks.
The additional controls reject 33 type mutations, 13 data mutations and
three nonunique or incomplete selections. Reversing candidate order must
preserve the result.

```sh
P=research/work-items/RE-010-node115-agent-serialize-borrowed-identity
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B tests/test_l1_shared_agent_serialize_borrowed_115.py -v
python3 -B "$P/verify.py" --controls
python3 -B "$P/instance-replay/controls.py"
python3 -B "$P/linked-replay/controls.py"
```
