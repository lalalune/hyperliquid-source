# RE-012 — What do the #115 startup warnings about root and validator node IPs print?

- Component ID: `node-runtime`
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Base commit: `aefe718388` (origin/main). Model file: `src/node-runtime/src/local_abci_state.rs`.
- Claim status: observations from the pinned ELF (static decoding and interpretation of #115 code),
  two labelled inferences, and two model functions that replay the observed lines.
- Scope: the three sites that print these warnings (the root and validator arms of the local-state
  check in FDE `0x2adce40`, and the local restore `0x2cc1120`), the template grammar of
  `core::fmt::write` `0x1680500`, both templates, and the formatting of the message and the root
  list down to the output writer.
- Excluded: the time formatter `0x2e41fb0` and the label formatter `0x24a7c50` (the time and the
  label are inputs here), the label initializer behind `0x64f01a8`, `std::io::_print` `0x5c9b830`
  and where standard output goes, and byte identity of any function.

The ELF was read as data and never executed. No network, key or dataset was used.

## Question

[Startup root entry type](../RE-012-node115-startup-root-entry-type/README.md) found that the root
arm prints the copied root list and the validator arm prints a message, and noted that the model
emits neither line. What exactly do the lines say, including the list and the 10,000-byte budget?

## Answer

With `T` for the time and `hl-node` for the program label:

```
T WARN >>> hl-node @@ using root node ips @@ [root_node_ips: [Ip(192.0.2.1), Ip(192.0.2.2), Ip(192.0.2.1)]]\n\n
T WARN >>> hl-node @@ using validator node ips\n\n
```

1. The root arm prints the first line with the Debug text of the copied list: order and repeats are
   kept, and each entry is `Ip(a.b.c.d)`. The validator arm and the local restore print the second.
2. The message and the list each pass through the 10,000-byte `LimitedDisplay` adapter. A list text
   of 9,999 bytes prints whole. A text of exactly 10,000 bytes prints whole and is followed by
   `[...]`, because the adapter tests only whether the budget is spent. Longer text is cut at
   10,000 bytes, inside a piece if need be, and followed by `[...]`. The closing `]` of the
   template is printed in every case.

## Evidence (observations, re-derived by `verify.py`)

| Site | Bytes show | Meaning |
| --- | --- | --- |
| `0x2ade011..0x2ade12d` (FDE `0x2adce40`) | clock through slot `0x64e0990`; time format `0x605523` (22 bytes); label from slot `0x64e11d0` into `rsp+0x140`; argument array at `rsp+0x80`: `(r14, 0x2e41fb0)`, `(rsp+0x140, 0x24a7c50)`, `(rsp+0x170, 0x2600610)`, `(rsp+0x120, 0x2600010)`; `rsp+0x170` holds `(0x6059d3, 0x27)`; `[rsp+0x120] = r15`; `lea rdi, [0x43099f]`; `call [0x64e0ae8]` | The root arm prints the message and the list. |
| `0x2ade353..0x2ade44f` (same FDE) | the same clock and time format; label copied from `0x64f0198` when `[0x64f01a8]` is 0; arguments `(r14, 0x2e41fb0)`, `(rsp+0x140, 0x24a7c50)`, `(rsp+0x170, 0x2600610)`; `(0x605a0b, 0x31)`; template `0x43460d` | The validator arm prints the message only. |
| `0x2cc2f4c..0x2cc306a` (FDE `0x2cc1120`) | the same, with the time format copy `0x60eb8a`, the label at `rsp+0x730`, arguments at `rsp+0x7d0` and `(0x60ee87, 0x31)`, a second copy of the literal | The local restore prints the same line as the validator arm. |
| slot `0x64e0ae8` | RELATIVE `0x5c9b830` | `std::io::_print`, as [print-address](../RE-012-i11358-print-address/README.md) records. |
| `0x1680500..0x16806c0` | an odd argument word: `shr rbx, 1` and one `write_str`; byte 0: end; byte below `0x80`: literal of that length; `0x80`: 16-bit length and literal; `0xc0`: next argument with options `0x60000020`; argument `i` at `[rcx + 16*i]` (value, formatter) | The template grammar. `0x27 = 19 << 1 \| 1` and `0x31 = 24 << 1 \| 1` are literal `fmt::Arguments`. |
| `0x43099f`, `0x43460d`, `0x43b857` | decode to `{} WARN >>> {} @@ {} @@ [root_node_ips: {}]\n\n` (4 arguments), `{} WARN >>> {} @@ {}\n\n` (3) and `{}` | The templates. |
| `0x2600010`, `0x2600610` (FDEs of `0x78` bytes) | writer `(formatter, 0x2710)` with vtable `0x6433888` (`write_str` RELATIVE `0x14cd3b0`); template `0x43b857`; inner formatter `0x22f4960` or slot `0x64e0120` (RELATIVE `0x1688720`); `cmp [rsp+0x10], 0` then `write_str("[...]", 5)` (`0x5f2605`) | The two `LimitedDisplay` adapters. |

## Interpretation (observations)

`verify.py` runs `0x1680500` with `tools/x86_115.Machine` over each template, with every RELATIVE
slot resolved. The output writer is a hook that collects bytes. Two hooks in the time and label
slots write `T` and `hl-node`. The message pair and a `(cap, ptr, len)` list of four-byte entries are
formatted by #115 code: `0x2600610`, `0x1688720`, `0x2600010`, `0x22f4960`, `0x167e150`, the entry
formatter `0x26a0fe0`, `0x25eade0` and its tail jump through slot `0x64e1068` to `0x16885f0`,
`0x1686ad0`, `0x167e9d0`, `0x1686260` and the writer `0x14cd3b0`. A call may reach only the 12
functions in `REAL` in `verify.py`: `0x1680500` and those above except `0x16885f0`, which is reached
by a jump. A call to any other function halts the run. The names that `verify.py` gives them (list
entry step, `u8` Display, `pad_integral`) are inferred from their use, not observed.

There are 11 cases. Nine use the root template: an empty list, one entry, a repeated entry, an
unsorted list with `0.0.0.0` and `255.255.255.255`, lists whose Debug text is 9,999, 10,000 and
10,001 bytes long, 1,000 entries, and a list whose piece `Ip` starts at byte 9,999, so the writer
keeps only `I`. The other two run the plain template with the messages of the validator arm and of
the local restore. The lines are stored in [`cases.jsonl`](cases.jsonl).

## Inferences

1. The time argument is a chrono `DelayedFormat` and the label is the file name of the executable,
   as [print-address](../RE-012-i11358-print-address/README.md) infers for the same two arguments.
   Neither formatter is interpreted here.
2. The root list printed is the copy that `0x2323340` makes of `GossipConfigInner.root_node_ips`
   ([startup root entry type](../RE-012-node115-startup-root-entry-type/README.md)). The copy keeps
   order and repeats, so printing the configuration's list gives the same text.

## Model comparison

`local_abci_state.rs` now has `root_node_ips_warning(time, program, root_node_ips)` and
`validator_node_ips_warning(time, program)`. They format the decoded templates with
`LimitedDisplay(format_args!(..))` for the messages and `LimitedDisplay(root_node_ips)` with `{:?}`
for the list, as `node115_base::limited_display` models the adapter. The root list is
`&[RootNodeIp]`, so `GossipConfigInner.root_node_ips` can be passed with no type change. The
functions return the line and do not print it. `prepare` and the local restore model do not call
them yet.

[`startup_ip_warnings.rs`](../../../src/node-runtime/tests/startup_ip_warnings.rs) replays the 11
cases. [`model_controls.py`](model_controls.py) applies four mutations, one at a time, and
restores the source each time: the list without the byte budget, the list sorted, one final newline
instead of two, and a shortened validator message. Each one makes the replay fail.

## Corruption controls

`verify.py` reruns its checks on 9 mutated copies of the image. Seven are rejected by static checks:
the root list formatted by the message adapter, a root message length word of `0x25`, the validator
arm printing the root template, the local restore message one byte later, a changed separator in
the root template, an argument byte with flags in the plain template, and a budget of `0x2700`. Two
are rejected only by the replay: the entry formatter's `Ip` changed to `Iq`, and the writer's
`jae` at `0x14cd3bf` made unconditional, which stops it from cutting a piece. Each must fail the
check it names.

## Reproduce

```
python3 research/work-items/RE-012-node115-startup-ip-warnings/verify.py
cargo +1.95.0 test --locked --offline --manifest-path src/node-runtime/Cargo.toml --test startup_ip_warnings
cargo +1.95.0 test --locked --offline --release --manifest-path src/node-runtime/Cargo.toml --test startup_ip_warnings
CARGO_TARGET_DIR=work/target python3 research/work-items/RE-012-node115-startup-ip-warnings/model_controls.py
(cd research/work-items/RE-012-node115-startup-ip-warnings && sha256sum -c MANIFEST.sha256)
```

These need Python 3 with capstone 5 and Rust 1.95.0, and they run offline. `verify.py --write`
regenerates `cases.jsonl`; without it, the file must match. [validation.txt](validation.txt)
records the runs.

## Results and limitations

- `verify.py`: all observations hold, the 11 interpreted lines match `cases.jsonl`, and 9 of 9
  corruption controls are rejected.
- Tests: the replay passes in debug and release, and all 67 `node-runtime` test targets pass
  (277 tests).
- Model controls: 4 of 4 mutations fail the replay, and the source is restored.
- Only linear ranges are decoded. The slow label paths `0x2ade57f` and `0x2cc3e01` are not
  followed. The time and label texts are inputs, and `_print` is not interpreted.
- No progress gate is requested. This is behavior evidence for code that is not compared byte for
  byte.

Next question: wire the two lines into the model's startup path. `prepare` would need a warning
sink for the root and validator arms, and the local restore model one for its validator line, with
the time and the program label supplied as in `hl-node`'s `print_address_line`.
