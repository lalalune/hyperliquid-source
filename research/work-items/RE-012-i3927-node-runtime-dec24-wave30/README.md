# RE-012 #3927, dec24 wave 30: round tracker built from the state (1 FDE, 942 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run.
- Result: `0x2cbfd10` (node-runtime, 942 bytes) equals one compiled function outside the relocation fields, over its
  complete `.eh_frame` FDE. `tools/unwind_compare_115.py` gives `equal`.

## Observed

- The argument is a reference to a box. The function reads the words at `+0x18` and `+0x20`, the chain byte at `+0xb9a` and
  passes the address of `+0xd88` on.
- The result has 0x90 bytes. `+0` and `+0x28` are empty small maps, each followed by the word from `+0x20`. `+0x50` holds the
  word from `+0x18`, then twice the word from `+0x20`, then zero. `+0x70` is a set of 20-byte keys. `+0x88` is a float from
  a table with four entries, indexed by the chain byte: 0.6, 0.0, 0.001, 0.6 (`0x458800`).
- The set comes from another set, chosen by the chain. Chain 3 uses a lazy static whose value has 24 bytes (its state word
  is at `+0x18`), the others call `0x46f3fc0`. It is walked, mapped and collected by `0x451d490` (matched before), then
  collected again by `0x22bd170`.
- `0x2af6580` makes a snapshot of 0xb0 bytes from the same box and two empty options. Its two lists go to `0x5acfd40` (map at
  `+0x28`, 32-byte rows) and `0x5ad0110` (map at `+0`, 64-byte rows). The word at `+0x90` replaces `+0x60` unless it is smaller.
- One more lazy static (`0x64f01c0`) is forced and its value is not used. The slow paths of the two statics point to
  separate copies of std's source location, so the statics come from two crates.

## What the bytes required

- Fields are declared as clock, first map, second map, set, rate, and the start word before its map. The writes follow
  the declaration. Rust's own layout then gives the node's offsets without `repr(C)`; the harness asserts them.
- The initialiser evaluates the clock first and the map at `+0x28` before the one at `+0`.
- The two empty options are passed by value. The first is larger than the second, which decides their stack slots.
- The first set is made in a function that receives the address of `+0xd88`. Written in place, that address is taken later.

## Inferred, not established

- All names and the spelling, and that `+0x18` is a time and `+0x20` a round.
- The types of the options, the snapshot and the rows are stand-ins. The bodies of the callees are not compared.
- Sixteen codegen units are used.

## Checks

`verify.py` checks the target digest, the complete FDE, equality outside relocation fields, that each direct call lands
on an FDE start or in the PLT, that referents and destinations correspond one to one, and the address of
`_rjem_sdallocx` and `_Unwind_Resume`. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and
requires the committed body. `--self-test` rejects one flipped bit at every byte outside the relocation fields plus six
structural corruptions.
