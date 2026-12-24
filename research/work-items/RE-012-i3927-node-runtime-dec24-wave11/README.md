# RE-012 #3927, dec24 wave 11: the `node_config.json` loader (1 FDE, 613 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run.
- Result: every byte outside the relocation fields is equal over the complete `.eh_frame` FDE, and the unwind record
  is equal.

| Key | #115 start | Bytes | Attribution | Compiled function |
| --- | --- | ---: | --- | --- |
| `node_config` | `0x2c7ee90` | 613 | node-runtime, first-party | load a fixed file into a watcher, no fallback |

## Relation to earlier work

`RE-001-node115-foundation-tracker-load-paths` registered the twin loader `0x2c7f100` (`firewall_ips.json`) and tried
this one without a match (589 B). Its note lists the forms that were tried. The semantics were known from there and
from `RE-015-node115-node-config-watcher`. This packet adds the missing source form.

## Observed

- The path is `{}/hyperliquid_data/node_config.json`, formatted with the second string of the static configuration.
- The modification time is read before the file. Either error is returned after the path is freed.
- After decoding, a lazy static in the same crate is forced. A panic there frees the decoded vector, then the path.
- The result holds the path at +0x00, the 56-byte value at +0x18, 5.0 at +0x50, an empty last time at +0x58, no error at
  +0x68 and the modification time at +0x70.

## What the match says about the source

- The path arrives inside a larger value returned by a helper, and the loader moves it out first. With a plain
  `String` argument the capacity stays in memory and the function is 589 B.
- That value is 32 bytes with the string at the start. Nothing is stored in the other eight bytes here. The path type
  of the twin's packet has a `create` flag; writing such a flag leaves one store that #115 does not have.
- The rate gate comes from a constructor that can fail, unwrapped after the lazy static. A literal is 603 B.
- The two lazy statics use separate copies of one standard library location (`once.rs:219:20`, at `0x64b6720` and
  `0x63fe278`). This follows when the path helper is compiled in the upstream crate and imported by thin LTO.

## Inferred, not established

- All names are ours, as is the meaning of the eight unwritten bytes. The model leaves them uninitialized on purpose;
  the original may be an enum or another type.
- The value is modelled as one vector of 4-byte rows and four words. Only its size and drop code are used here.
- That the constructor returns an option rather than a result is not decided: the result form was only tried in
  combinations that differ in other ways.
- Sixteen codegen units are a build condition, not a finding about the original build.

## Checks

`verify.py` checks the target digest, that the window is one complete FDE, equality outside relocation fields, that each
direct call lands on an FDE start or in the PLT, that referents and destinations correspond one to one, and the address
of `_rjem_sdallocx` and `_Unwind_Resume`. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and
requires the committed body. The unwind verdict is in [offline.log](offline.log). `--self-test` rejects one flipped bit
at every byte outside the relocation fields plus six structural corruptions.

`bodies.bin` keeps relocation fields zero. Their destinations in `records.json` are decoded from #115 operands, so
they are observations, not output of the build. The harness has no dependency outside this packet.

    python3 research/work-items/RE-012-i3927-node-runtime-dec24-wave11/verify.py --rebuild --self-test
    python3 -m unittest tests.test_node_runtime_i3927_dec24_wave11_115
