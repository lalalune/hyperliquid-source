# RE-012 #3927, dec24 wave 43: start of the visor time-lock alerters (1 FDE, 2,005 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run. The harness is compiled, never run.
- `0x5a69e60` equals compiled Rust outside the relocation fields, over its complete `.eh_frame` FDE.
  `tools/unwind_compare_115.py` gives `equal`. Tag: node-runtime, first-party (source locations in `node/src/visor_time_lock.rs`).

The admission rule was described before in
[alerter-gate](../RE-012-node115-nonvalidator-mode2-startup-route/alerter-gate/), the flag reader in
[RE-012-node115-time-lock-readers-50dad90](../RE-012-node115-time-lock-readers-50dad90/) and the file filter in
[wave 23](../RE-012-i3927-node-runtime-dec24-wave23/). This packet covers the function that connects them.

## Observed

1. The flag file `{home}/hyperliquid_data/spawn_visor_time_lock_alerter` is read. A read error is dropped and counts as no value.
2. Without a value, the function goes on only if the first argument is 3 and the second does not point to 2. A value decides alone.
3. For each of the two visor kinds it takes the time-lock directory, lists the files, keeps the numbered `.json` names and takes
   the last number. An error or an empty list is reported ("could not initialize time lock, starting at zero") and gives 0.
4. It reads `{directory}/active` and parses it as an unsigned 64-bit number. An error is reported in the same way and gives 0.
5. It starts a supervised thread named `{visor} time lock alerter`. Its 24-byte closure holds the last number, the active index,
   the first argument and the visor kind.

## What the bytes required

| Source form | Effect |
| --- | --- |
| The sorted listing returns a `BTreeSet`, not a `Vec` | separate tag word in its result |
| The last number is taken in the loop body, not in a helper with its own `?` | the unset length of a failed listing stays a value of the loop |
| `{directory}/active` is formatted in its own small function | the string is written in place, and the slot of the text read later is apart |
| The thread name comes from `std::fmt::format` or `to_string`, not from `format!` | the string stays in its slot until it is dropped |

Each of these was tested against the other forms. With `format!` for the name the function has 2,032 bytes.

## Inferred, not established

- All names except the source path, and the meaning of the values 3 and 2 of the arguments.
- The iterator over the visor kinds is written like one derived by `strum`. A two-step iterator over an `Option` gave the same loop.
- The callees are stand-ins and are not credited here.

## Checks

`verify.py` checks the target digest, the complete FDE, equality outside relocation fields, that each direct call lands on an FDE
start or in the PLT, that referents and destinations correspond one to one, eleven known callees, four source locations with their
path, and eight message texts. `--rebuild` makes two offline builds, each with an empty `CARGO_HOME`, and requires the committed body.
`--self-test` rejects one flipped bit at every byte outside the relocation fields plus six structural corruptions.
