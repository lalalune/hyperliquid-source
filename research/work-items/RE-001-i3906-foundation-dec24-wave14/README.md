# RE-001 / #3906: foundation lower half, wave 14

One function of node #115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), from
`base/src/crit_msg.rs`. The rebuilt function has the size of the whole FDE and equals it in all bytes outside its
operands and one linker rewrite: 1,951 bytes, 1,624 raw-equal.

| Node function | Bytes | Raw-equal | What it is |
| --- | ---: | ---: | --- |
| `0x150b310` | 1,951 | 1,624 | reports a critical message, subject to the caller's options |

Earlier packets name this function as the sink of critical messages. It had no reconstruction.

## What the match shows

- The function takes the options by reference, the message as `fmt::Arguments`, and its caller's location. It copies
  only the file and line from the location, after the early returns.
- Options, in order: a reporting threshold (`Option<u64>`) and six flags. The first three are captured
  for the state handler, but its wrapper `0x1544990` never reads the first. It passes on the second, and "second or
  third" as a further argument. The second flag also adds the prefix `BUG: ` to the message.
- Early returns, in order: the fourth flag is set and the program byte of the process settings (`0x64f06c0`+0x48) is not
  14, 15 or 31; the thread-local flag is set and that byte is one of 1, 2, 6, 7, 8, 10, 11, 12, 13, 16, 19, 20, 26; the
  fifth flag is set and the static byte `0x64ffe51` is set; the sixth flag is set and the start grace period runs.
- With a threshold, the message is counted under `crit_msg_n_occurrences`, and a count below the threshold ends the
  call. The build mode is forced between the two steps, and its value is not used.
- The state handler then runs under `crit_msg_state`. If it returns two strings, a detached thread receives them.
- If the current thread already holds either lock, the message is not handled and `dropping alert: ...` is printed. The
  counting step does this inside its own function: its copies of the site and time are still live there.

## What is checked

- `verify.py --rebuild` builds twice with Cargo 1.95.0, offline, with an empty `CARGO_HOME`; `Cargo.lock` has no
  registry entry. Nothing is linked into an executable or run. Dependencies come from `src/*/vendor`.
- The thread-local load is compiled as `mov rax, [rip + x@GOTTPOFF]`. The node has the linker's immediate form. The
  comparison accepts only this rewrite (`gottpoff-ie-le` in `tools/byte_progress.py`), and the offset -0x638 must lie
  inside the node's TLS segment.
- 10 operands are not proven, because the harness has stand-ins or other bodies: `Utc::now` (264 bytes here, 261 in the
  node), the grace check `0x1547310`, the held-lock probe `0x15d3ff0` and its thread-local key (two uses each), the two
  tracking scopes `0x154c0c0` and `0x154bec0`, and the occurrence counter `0x1563d10` (two uses).
- `--self-test` flips one bit of every compared byte and changes operands, extents and digests.

The same harness still compiles `0x150ad00` (wave 11) to its exact form; it is not counted again. Blank lines in
`crit_msg.rs` give the message at line 96 and the lock call at 46:17 of `lazy_mutex.rs` the node's positions. Names of
types, fields and flags are inferred, and the program byte values have no names here. Several spellings of the
counting step compile to the same bytes, so the one used is not a claim about the original text. No component gate
changes. `offline.log` is the output of `python3 -B verify.py --rebuild --self-test`.
