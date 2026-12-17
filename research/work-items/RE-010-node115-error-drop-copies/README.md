# RE-010 #3924: twelve more copies of the error's drop code

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison.

The node holds 13 copies of the 842-byte drop code of its 112-byte error. `RE-005-node115-error-drop-glue`
matched 0x36dae30. This packet matches the other twelve, 10,104 bytes, with the same source model:

0x189d310, 0x2436940, 0x2931e00, 0x38f6320, 0x3d08df0, 0x3d8d370, 0x44e0810, 0x4871560, 0x4f32560,
0x51c0fd0, 0x53db290, 0x57e1600.

0x44e0810 is the one used most. It has over a thousand direct call sites, some of them in action-dispatch
handlers.

## What is compared

- Text: every FDE extent is exact. With each operand set to its stated address, all bytes equal the node.
- Operands: 16 per copy. Every copy has its own four jump tables (225 entries), compared case by case, its own
  drop of `std::io::Error` and its own drop of the nested 38-variant enum. Both must be FDE starts. The
  `_rjem_sdallocx` GOT slot is checked by content.
- CIE, CFI and the exception table equal the node.
- Every copy is compared with a build of its own.

## What differs from RE-005

- The model sources `lib.rs` and `tags.rs` are read from that packet and not copied.
- `Cargo.toml` uses anyhow 1.0.104 and rmp 0.8.15 instead of 1.0.105 and 0.8.14. The result is the same, so
  this comparison does not tell these versions apart.
- All dependencies come from vendor directories in this repository. The build needs neither the network nor a
  cargo cache.

## Open

- The model's names are placeholders, and most tags hold fillers. RE-005 lists what the model does and does not show.
- The windows are registered under action-wire, like the first copy, because the type is shared by all
  components.
- The callees are registered by other packets and not compared here.

## Reproduce

Python 3 with Capstone 5 and rustc 1.95.0. The verifier reuses `RE-010-node115-vote-event-handlers/verify.py` and
`RE-010-node115-selection-collectors/verify.py`.

```sh
p=research/work-items/RE-010-node115-error-drop-copies
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest tests.test_action_wire_error_drop_copies_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has the output. The captured node was not executed.
