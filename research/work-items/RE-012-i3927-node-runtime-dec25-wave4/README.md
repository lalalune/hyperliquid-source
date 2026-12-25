# RE-012 #3927, dec25 wave 4: reachability check future poll (2 FDEs, 9,384 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run. The harness is compiled, never run.
- `0x2ae6d70` and `0x2cb2570` (4,692 B each) are two copies of one function. Each equals the same compiled Rust outside the
  relocation fields, over its complete `.eh_frame` FDE. `tools/unwind_compare_115.py` gives `equal` for both.
- Tag: node-runtime, first-party (locations `node/src/hl_node.rs:359:85` to `398:13`).

Earlier packets read parts of it: [change-validator profile](../RE-012-i3929-change-validator-profile/),
[ten-minute cutoff](../RE-012-date-time-display-115/ten-minute-cutoff/) and [filtered row sets](../RE-001-node115-filtered-row-sets/).

## Observed

1. The state's time plus 600 seconds, held at the largest time, must not be before the clock. Otherwise the check panics and asks for a newer state.
2. The node addresses are computed for the chain. The file `firewall_ips` is loaded behind a profiled lock; a load error panics.
3. The addresses are cloned and filtered with that lock and the report flag set. The result is dropped unread.
4. The IPv4 addresses of the unfiltered map are collected into a set and logged.
5. For each address, ports 4001 to 4004 are tried one after the other with the shell command `timeout 3 nc -zv <ip> <port>`.
6. A failed command logs the address and port and adds them to a second set. The error is then dropped.
7. If that set is not empty, the check panics and lists it. Otherwise it logs `all node ips are reachable`.

## What the bytes required

| Source form | Effect |
| --- | --- |
| 16 codegen units (in an earlier form 8 to 64 gave one body, 5 to 7 others) | clones, drops and the time addition are inlined only by ThinLTO |
| The state is behind an `Arc` | the state pointer is loaded again after each call |
| Time addition by value in another module, not `#[inline]` | the fallback is chosen by pointer to `NaiveDateTime::MAX` |
| The address map is an enum in a struct | the clone goes through one more copy (849 of 861 instructions instead of 642) |
| The third collection of the addresses is a set, not a map | the order of the final copies |
| The map's `iter` is not `#[inline]` | one byte move of the iterator tag |
| The command text is formatted inside the awaited call | order of one 24-byte copy, the last two instructions |
| Edition 2024 for the crate of the function | 2021 gives 4,676 B |

## Inferred, not established

- The lock, file tracker, shell future, state and the two address functions are layout stand-ins. Their bodies are not credited here.
- `Shell` is written as a struct; in the node it is an async function's future. Only its size, first fields and state byte are used.
- `mode: 2` in the command and the `None` argument of the address function: the bytes show the values, not their meaning.
- The function `others` and the two callers only keep shared callees out of line.
- All names except the source path and the message texts. Each source form above is one that gives the bytes, not the only possible one.

## Checks

`verify.py` checks the target digest, both complete FDEs, equality outside relocation fields, the four cases of each jump table, that
each direct call lands on an FDE start or in the PLT, that referents and destinations correspond one to one, every named destination,
the source locations and paths, the constants and the message texts. `--rebuild` makes two offline builds, each with an empty
`CARGO_HOME`, and requires the committed body. `--self-test` rejects one flipped bit at every byte outside the relocation fields plus
six structural corruptions per window. `offline.log` has the output. `harness/Cargo.lock` has no registry entry.
