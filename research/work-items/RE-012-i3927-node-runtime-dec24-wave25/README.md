# RE-012 #3927, dec24 wave 25: constructor of the replica line writer (1 FDE, 956 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run.
- Result: `0x595ac30` (node-runtime, first-party, 956 bytes) equals one compiled function outside the relocation
  fields, over its complete `.eh_frame` FDE. `tools/unwind_compare_115.py` gives `equal`.
- `RE-017-node115-replica-capture-path` describes the path it builds. This packet adds the compiled form, the start-up
  line and the fields that are filled. The writing method `0x595a6b0` is wave 24.

## Observed

- The directory is `{root}/data/{name}/{run}`. The root is the string at `+0x18` of the lazy value at `0x64f06c0`. The
  one caller, `0x5a6dd30` (open), passes `replica_cmds` as the name.
- One line is printed: `<UTC time> WARN >>> <program> @@ writing {name} data to {directory}` and two newlines. The message
  goes through the length-limited display at `0x582a220`.
- The first file is `{directory}/{UTC date}/{start}`, with the start height as given. It is not rounded here, while the
  writing method rounds every later one down to a multiple of 10,000.
- The result holds the directory at `+0`, the liner at `+0x18`, the start height at `+0x68` and the flag at `+0x70`.

## Method

- The path helper is the one of wave 24. The liner is created inside the struct expression, before the directory is
  moved. Bound to a variable first, it gets a stack slot of its own and the frame is 0x50 bytes larger.
- The clock value is dropped with one signed comparison. The harness here gives that with one, two and three codegen
  units and not with sixteen. In a larger harness the same source gave it with one unit only, so this depends on the
  build layout and says nothing about the source.

## Inferred, not established

- That the source has this spelling, and all names, including that the flag means "keep old files".
- The bodies in `harness/base` are stand-ins and are not compared, among them the initializers of the lazy values at
  `0x64f06c0` and `0x64f0190`.

## Checks

`verify.py` checks the target digest, the complete FDE, equality outside relocation fields, that each direct call lands
on an FDE start or in the PLT, that referents and destinations correspond one to one, and the address of
`_rjem_sdallocx` and `_Unwind_Resume`. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and
requires the committed body. `--self-test` rejects one flipped bit at every byte outside the relocation fields plus six
structural corruptions.
