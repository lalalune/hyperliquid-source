# RE-001 / #3906: foundation, wave 23: builder of a process entry

One function of node #115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`). The rebuilt function has
the size of the whole FDE and equals it in all bytes outside its operands.

| Node function | Bytes | Raw-equal | Owner |
| --- | ---: | ---: | --- |
| `0x1564b30`, builder of a 0xb0-byte process entry | 2,085 | 1,892 | first party |

## What it does

The run-client thread (`0x155f8d0`, packet RE-001-node115-foundation-run-client) calls it with a program name, an optional
argument text, a build selection and an optional list of further arguments. It:

1. appends ` zip-and-upload` to the argument text (an absent text counts as empty);
2. asks the binary path selector `0x1564870` for the path and for a flag;
3. names the entry `Ren.rs PATH ARGS[id=N]`, where N is a fresh suffix (`0x1564620`) modulo 10,000, and takes the monotonic time;
4. splits the trimmed text at each space into the argument list;
5. if the flag is set, puts `--running-from-script` first, and then puts each further argument first in turn, so these end
   up in reverse order ahead of the flag;
6. returns the entry with no child, no restarts, both delays 1,000,000.0, the current wall-clock time and a boxed function
   that lists watched files (vtable `0x63fe5b8`).

If the flag is not set, the further arguments are dropped unused.

## What the source form decides

| Change from the harness | Bytes | Observation |
| --- | ---: | --- |
| none | 2,085 | equal |
| all in one function, not a constructor that borrows the text | 1,997 | the text is freed before the further arguments |
| hook passed after the further arguments | 2,077 | cleanup blocks merge |
| hook not passed as an argument | 2,083 | cleanup blocks merge |
| no other user of `trim` in the crate | 2,081 | the `trim` call gets a landing pad; the node has none |

The field order `delay, max_delay, enabled, started, child, restarts, stopped, timer` after the hook follows from the order of the stores;
the offsets agree with the entry drop packet (RE-001-node115-foundation-entry-drop).

## What is checked

- `verify.py --rebuild` builds twice with Cargo 1.95.0, offline, with an empty `CARGO_HOME`; `Cargo.lock` has no
  registry entry. Nothing is linked into an executable or run. Dependencies come from `src/`.
- `--self-test` flips one bit of every compared byte and changes operands, extents and digests.
- Texts and constants are compared with the node's bytes.
- Six of 51 operands are not proven, because the harness has other bodies for the callees: the path selector and the fresh suffix
  (placeholders here; both have their own exact matches), the `collect` of the split (629 bytes here, 869 in the node),
  `chrono::Utc::now` (264 and 261), and the vtable of the hook (twice; same size, alignment and slots, other functions).

Build devices, not claims about the node: two codegen units, the module `text` (users of `trim`), and `dispatch`, `keep` and `keep2` (owners
of an entry). Names of functions, fields and types are inferred. No component gate changes. `offline.log` is the output
of `python3 -B verify.py --rebuild --self-test`.
