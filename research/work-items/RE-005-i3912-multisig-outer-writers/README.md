# RE-005 · #3912 · Two tagged MultiSig writers with an inline payload

Target Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [earlier static replay](../RE-005-i3912-multisig-rmp-link/README.md)
found three encoders producing the same tagged MessagePack. The two
unregistered functions both write the nested payload inline. Can different
Rust collection types account for both bodies and all of their operands?

## Evidence

- Change types: non-ui
- Test results: [Offline run](validation.txt) on Linux x86-64 at `deaa7f8a2770983460710d9e86d25ed9078a5708` plus this packet and the new test. Rust 1.95.0 linked each variant twice identically. Each build passed all 10 tagged vectors. Seven focused Python tests passed, including regeneration of the prior wire and growth traces.
- Proof of change: [Full comparison](comparison.json) for two previously uncovered functions. The two builds yield 1,294 identical bytes outside 47 compiler fields. Predicting the fields with both FDEs withheld yields 1,482 of 1,482 raw bytes. No final masks.
- Runtime logs: [Builds, comparison and negative controls](validation.txt). Only independently authored Rust ran natively. All node analysis used a static ELF image. No keys, live transactions or network inputs were involved.

## Observations

| Full FDE, end exclusive | Call from Action | Raw linked | Outside fields | Placed |
| --- | --- | ---: | ---: | ---: |
| `0x2d45780..0x2d45a72` | `0x2bd0acc` | 672/754 | 658/658 | 754/754 |
| `0x4d91dd0..0x4d920a8` | `0x4d8695d` | 653/728 | 636/636 | 728/728 |

The callers at `0x2bce570` and `0x4d84400` construct four literal
pointer/length pairs for Action, MultiSig, type and multiSig. The first
writer takes the UnvalidatedCollection path at `0x2272fc0`. The other
calls collect_seq at `0x527bc60`. Each loop has three direct call sites
to its Signature function, respectively `0x2dd2be0` and `0x53d7120`.

[outer.rs](outer.rs) reuses only the earlier tagged harness's dispatcher
scaffolding and independent dependencies. [payload.rs](payload.rs) uses
a newtype around a Vec and derives Serialize for the collection variant.
The sequence variant passes a plain Vec and implements SerializeStruct
in the action module. The address fields use separate calls. The
identifiers, module arrangement and Rust types are reconstruction choices.

The first derived sequence build emitted 742 bytes. Sharing the action
module and keeping the manual Serialize boundary emitted 728. A separate
negative result came from using an empty braced struct for the nested
noop. In array mode that produced `91 a4 6e6f6f70` where the target
emits `81 a4 74797065 a4 6e6f6f70`. The [dispatcher evidence](../RE-005-node115-action-serialize-dispatch/action_serialize.rs)
identifies a unit struct. Both builds with the unit struct now agree with
the [target vectors](../RE-005-i3912-multisig-rmp-link/wrappers.tsv) at
0, 1, 2, 15 and 16 signatures in both modes.

## Placement and limits

[outer_writers.py](outer_writers.py) reads [the linker records](compiler.json)
from each Rust executable. [Collection](collection.hex) and
[sequence](sequence.hex) hold the original linked bytes. Each call
must reach a function symbol. Section-relative symbols retain their
actual addends. Both target bodies are filled first with zeros and again
with FF before resolving any fields. The two passes must agree.

- Recover the array, map, string and U256 calls from the corresponding
  Signature encoder. Bind the embedded Action to the calling dispatcher.
- For each group of literal keys use the nearest two sibling functions
  with all corresponding compiler references in the [serializer archive](../RE-010-alt-action-serializers/README.md).
  Require both to agree. Check their FDEs and unmasked compiler bytes.
- Each string writer has three 114-byte address encoders with matching
  instruction shapes and hex slot. The unique Address peer gives
  `0x24a57d0` or `0x537f700`. Of the two remaining candidates per
  family only one has no outside direct E8 reference in the redacted
  text. That rule predicts `0x24256c0` and `0x57d6450` for outerSigner.
  This is a placement inference. The reference scan records byte-pattern
  candidates and cannot rule out indirect callers. Using either other
  function fails the raw comparison in both cases.
- Resolve only the original compiler fields, then compare the
  [placed functions](placed.hex) to the pristine ELF. Shifting any of
  the 47 destinations by eight bytes fails. Tests also reject altered
  caller tag lengths, compiler addends and truncated compiler bodies.

These are two full serializer functions. The dispatcher scaffolding,
helper implementations, all possible nested actions, historical source
types and component identity remain outside this result.

## Reproduction

From the repository root with the locked offline sv1 dependencies available,
run the following commands.

```sh
d=research/work-items/RE-005-i3912-multisig-outer-writers
bash "$d/build.sh"
uv run --offline --with pyelftools==0.33 python -B "$d/outer_writers.py"
python3 -B -m unittest -v tests/test_action_wire_multisig_outer_writers_115.py tests/test_action_wire_multisig_rmp_link_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
