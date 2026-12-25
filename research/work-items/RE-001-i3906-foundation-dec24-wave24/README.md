# RE-001 / #3906: foundation, wave 24: start of a process entry

One function of node #115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`). The rebuilt function has
the size of the whole FDE and equals it in all bytes outside its operands.

| Node function | Bytes | Raw-equal | Owner |
| --- | ---: | ---: | --- |
| `0x1565460`, start or restart of a process entry, `base/src/ren.rs` | 2,533 | 2,127 | first party |

## What it does

It takes the 0xb0-byte entry built by `0x1564b30` (packet RE-001-i3906-foundation-dec24-wave23) and a reason byte.

1. If the entry has a child, it kills it (a failure panics with the child and the error) and waits for it.
2. It takes the UTC time. On a new day the restart count goes back to 0. The time becomes the start time.
3. It computes the seconds to the next UTC midnight (not below 0; infinity counts as 0). If the entry is enabled and the
   maximum delay is larger, the delay is that value plus 0.1 s; otherwise it is the maximum delay.
4. It opens `CHAM_DIR/data/log/infra/error/YYYYMMDD` for appending, after creating the parent directories.
5. It calls the entry's hook with the date and the hour and drops the list the hook returns.
6. It runs the program with its arguments and the open file as stderr (a failure panics with name, arguments and error), and
   stores the child.
7. For reasons 1 and 2 it adds one to the restart count, saturating.

The cached argument text (`0x64f01c0`) is initialised at six places and not used, in both arms before the hook too. This looks like
the rest of log messages that are compiled out; the messages themselves cannot be read from the code.

## What the source form decides

| Change from the harness | Bytes | Observation |
| --- | ---: | --- |
| none | 2,533 | equal |
| name and arguments also passed to `Command` through the two locals the panic closure captures | 2,539 | the locals lose their storage markers and get own stack slots |
| no locals for them | 2,512 | the closure gets the field addresses directly |
| seconds computed in place, not in a small function | 2,533 | seven instructions in another order |
| finite test of the delay through `is_finite`, not through the bits | 2,539 | the test is folded into the comparison with infinity |

## What is checked

- `verify.py --rebuild` builds twice with Cargo 1.95.0, offline, with an empty `CARGO_HOME`; `Cargo.lock` has no
  registry entry. Nothing is linked into an executable or run. Dependencies come from `src/`.
- `--self-test` flips one bit of every compared byte and changes operands, extents and digests.
- Panic locations are compared by file, line and column (228:42 and 234:14 of `base/src/ren.rs`, and those of chrono and std).
- The two panic closures equal `0x1565e50` and `0x1565ec0` outside their operands.
- 14 of 105 operands are not proven, because the harness has other bodies for the callees: `chrono::Utc::now` (four times, 264 bytes
  here, 261 in the node), `checked_add_offset` (twice, 417 and 428), the initialiser of the argument text (five times, a stand-in;
  the static is the one named in `plan.json`), the directory helper `0x15020f0` (209 and 210), and `Process::wait` and
  `Command::spawn` of std (this build inlines callees that the node calls).

Build devices, not claims about the node: four codegen units, blank lines that put the calls on the node's lines, the module `text`, and
`dispatch`, `keep` and `keep2`. Names of functions, fields, reasons and types are inferred. No component gate changes.
`offline.log` is the output of `python3 -B verify.py --rebuild --self-test`.
