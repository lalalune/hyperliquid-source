# RE-002 · clap 2.34.0 parser and help functions

- **Issue**: #3929. **Target**: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Question**: why did `Parser::get_matches_with`, `Help::write_arg` and their neighbours miss in the
  earlier clap builds?
- **Build**: [harness](harness/) with clap 2.34.0 (default features off), textwrap 0.11.0,
  **unicode-width 0.1.13**, tikv-jemallocator 0.6.0, rustc 1.95.0 (59807616e 2026-04-14), `opt-level=3`,
  `overflow-checks`, thin LTO, `-C save-temps`
- **Credit**: dependency windows only. No first-party credit and no gate change.

## Result

15 complete FDEs, 58,417 bytes, match outside their relocation fields. 54,277 of those bytes are equal
before any relocation is applied; no window is fully raw-equal because the bodies are unlinked.
The largest are `get_matches_with` (`0x1630c90`, 17,970 bytes), `write_arg` (`0x1648390`, 10,487) and
`parse_help_subcommand` (`0x1636460`, 5,745).

## What was different

1. *Observation*: `write_all_args` at `0x16440b0` calls `unicode_width::str_width(s, false)` through the GOT
   (slot `0x64e1d40`, function `0x5d01bc0`). That function is already registered as unicode-width 0.1.13.
   With the 0.1.14 lockfile of the earlier clap packets the call is absorbed into a clap-local `str_width`
   and none of these functions match. Pinning 0.1.13 fixes ten functions of this group (30,842 bytes).
2. *Observation*: `get_matches_with` and `parse_help_subcommand` match when the program calls
   `App::get_matches()`. The earlier exercise called `get_matches_from_safe` with a `Vec` and generated shell
   completions as well. *Inference*: the node parses `std::env::args_os()` through `get_matches()`.

## Relocation check

[match.py](match.py) decodes every relocation field from the target and compares what it points at.
The fields are not predicted before the comparison and nothing here is linked.

| Status | Fields | Meaning |
| --- | ---: | --- |
| callee-equal | 540 | The FDE at the decoded address equals the callee built here, outside relocations |
| callee-not-in-build | 186 | jemalloc or std callee whose object is not among the saved ones; not checked further |
| callee-differs | 1 | `Colorizer::new` (`0x165b6d0`): the callee body differs from the one built here |
| data-equal | 183 | Strings, constants and vtables with the same bytes; pointers inside followed to depth 3 |
| data-not-in-build | 30 | Symbol defined outside the saved objects; not checked |
| location-equal | 31 | Same `core::panic::Location` |
| location-equal-below-crate | 49 | Same line, column and path below the crate directory (`z_vendor/clap` or a registry path) |
| import-equal | 69 | Same dynamic symbol |
| tls | 5 | Thread-local field, masked only |

A window with any different string, constant, Location, import or a callee address that is not a function
start is refused. None was refused in the final run.

## Limits

- `0x165dfb0` (1,379 bytes) and `0x165de90` (282 bytes) lie in the same region and are still unmatched.
- Six drop functions (`0x562fbb0`, `0x5640f90`, `0x5b1abe0`, `0x5b1bab0`, `0x5b20ab0`, `0x5b22180`) also match this
  build but were already registered by other packets; they are not part of this one.
- Copies and callers outside this build context were not searched by hand.
- The harness is an independent layout probe. It does not establish the node argument definitions.

## Reproduce

```sh
p=research/work-items/RE-002-i3929-p01-clap-parser-help
RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --locked \
  --manifest-path $p/harness/Cargo.toml --target-dir work/p01-clap
python3 -B $p/match.py --generate work/p01-clap/release/deps
python3 -B $p/match.py
```

[offline.log](offline.log) holds the runs behind every number, including the 0.1.14 build.
