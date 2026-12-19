# RE-006 · The modify twin 0x555f0d0 and the exchange copy's own value at +0x7c0

- Component ID: `orderbook` (issue 3915, behavior gate: "cancel and modify"); the operation sits
  above the book in `exchange` (issue 3919). Task RE-006.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: `origin/main @ 17b20a9b13`.
- Claim status: **observation** for the lines printed by the interpreted twin, the five words the
  consumer reads and the jumps they select; **inference** for "None" and for what the value is.
- Scope: perpetual arm of the twin `0x555f0d0` (7,297 B, shifted copy of `0x555d440`) run whole on
  the `+0xb70` exchange copy, with its placement `0x5900070`, engine `0x5909b30`, cancellation
  `0x58e0fa0`, journal `0x593b2f0` and consumer `0x51f9c70`. Excluded: the spot arm, the CGU-A copy
  `0x2c26ca0`, linked/builder/trigger orders, and the Some arms of the consumer. No byte windows,
  no gate change.

## The blocker this resolves

[`RE-006-i3915-modify-whole-call`](../RE-006-i3915-modify-whole-call/README.md) left the twin
unrun: on the world of [`RE-006-node115-engine-copy`](../RE-006-node115-engine-copy/README.md)
(every exchange field from `0x7c0` up placed `0xb70` higher, the skipped `0xb70` bytes filled with
`0xa5`, any read of them stops) it stopped in `0x51f9c70` at `0x51f9e98` reading copy exchange
`+0xd00`. The placement replay never reached that consumer; `modify` does, through the journal.

## Observations (target)

1. The two journal functions differ only in the pointer they pass (`records.json`, `pairs`):
   `0x593a7a0` has `lea rax, [rbx + 0xb9b]` where `0x593b2f0` has `lea rax, [rbx + 0x7c0]`, and they
   call different consumers, `0x5b65890` (965 B, 263 instructions) and `0x51f9c70` (2,858 B, 559).
   Four more pairs on this path have the same `+0xb9b` / `+0x7c0` difference
   (`0x54e9610`, `0x54f1270`, `0x54f2dd0`, `0x55a07e0`).
2. `0x5b65890` never reads the pointer: its only reads of `rdi` (`0x5b65a7c`, `0x5b65a88`,
   `0x5b65a8d`) follow `mov rdi, r14` at `0x5b65a79` in one straight run with no jump target inside
   (checked by `verify.py` with Capstone register access). It only dispatches on the event tag and
   drops the event. Original exchange `+0xb9b` therefore holds nothing that this path reads.
3. `0x51f9c70` reads its first argument, and so does `0x51cee20`, which it tail-calls for tag 3 at
   `0x51f9fab` through slot `0x64ebc08` (`R_X86_64_RELATIVE` -> `0x51cee20`). In all 38 sequences the only reads of copy `+0x7c0..+0x1330`
   are five 8-byte words, each compared with `1<<63` and followed by a jump:

   | Offset in the value | Copy exchange | Read at | Test | Jump |
   |---|---|---|---|---|
   | `+0x3b0` | `+0xb70` | `0x51f9dc7` | `cmp [rbp], r15` (r15 = `1<<63`) | `0x51f9dcb je` |
   | `+0x478` | `+0xc38` | `0x51f9dae` | `cmp [rbx+0x478], r15` | `0x51f9dba jne` |
   | `+0x540` | `+0xd00` | `0x51f9e98` | `xor eax,eax; cmp rax,[rbx+0x540]` | `0x51f9e9f jo` |
   | `+0x6d0` | `+0xe90` | `0x51cee40` | `xor eax,eax; cmp rax,[rdi+0x6d0]` | `0x51cee47 jno` |
   | `+0x9f0` | `+0x11b0` | `0x51f9d04` | `xor eax,eax; cmp rax,[rbx+0x9f0]` | `0x51f9d0b jo` |

   `0 - x` overflows only for `x = 1<<63`, so each test is "word equals `0x8000000000000000`". With
   all five equal to it, the consumer returns (or drops the event) without reading anything else.
   Any other value, or the inverted jump, goes on to read `+0xb68` (copy `+0x1328`, the last byte
   before `+0x1330`) or `+0xa00`, or reaches an indirect call the world does not model.
4. With those five words and everything else in the gap still `0xa5`, the twin prints **the same
   5,662 lines for all 38 sequences and 537 operations (238 `modify` calls)** as the committed
   `src/exchange/tests/data/modify_call_115.tsv` (SHA-256 `fae4316e…e9923`): 3,123,033 interpreted
   instructions in 286 functions; none of the 76 original functions of the pair table executes.

## Inference

The value at copy `+0x7c0` occupies the whole skipped region (reads reach `+0xb68`) and holds at
least five `Option`-like fields whose `None` is the `1<<63` niche (the niche of an `Option` around
a `Vec`/`String` capacity). The original exchange has no such value on this path (a pointer to a
byte offset that is never read). That the copy carries optional output writers is a lead only:
the binary has `node_trades`, `node_fills`, `node_raw_book_diffs`, `node_order_statuses`,
`misc_events` and the `write-*` flags, but no xref ties a field to a stream here. Which field is
which, and the Some arms, are not mapped.

So the twin's book behaviour equals the original's when its writers are absent, and the Rust
`Exchange::modify_perp_limit`, which already prints the committed lines
(`rust_modify_matches_target_call_for_call`), is validated against both copies. No Rust change.

## Controls (`replay.log`, `records.json`)

On the probe sequences `replace`, `alo_cross`, `always`:
- Each sentinel absent: the run stops at exactly its reading instruction (5/5).
- Each sentinel set to 0, and each of the five jumps inverted: the run stops (10/10, at `+0x1328`,
  `+0x11c0` or an unmodelled indirect call).
- The four named jumps of `RE-006-i3915-modify-whole-call` inverted in the twin
  (`0x555f312`, `0x555f952`, `0x555fcbf`, `0x555fece`; bytes checked equal to the original's):
  every one changes or stops a probe; the same jumps inverted in the original change nothing (4/4).
- Fields at the original offsets (no shift): all probes stop.

## Limits

- Only the all-None configuration of the copy's value is exercised; the Some arms (`0x51fa0c2`,
  `0x51fa548`, `0x51f9edb`, `0x50fd0e0` path) are not run or decoded.
- Spot arm and CGU-A copy `0x2c26ca0` not run. Behavioural comparison only; no byte equivalence.

## Reproduce

```sh
P=research/work-items/RE-006-i3915-modify-twin-sink
python3 -B $P/verify.py            # 38 sequences + 24 controls; records must not drift (~1 min)
python3 -B $P/verify.py --save     # rewrite records.json and replay.log
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test whole_call_115
(cd $P && sha256sum -c MANIFEST.sha256)
```

Python 3.12 with Capstone (register access check and the pair table of
`RE-006-node115-engine-copy/pairs.py`), interpreter `tools/x86_115.py`. Nothing is executed
natively; nothing touches the network.

Next question: run the spot arm of `0x555d440` (through `0x58fe4d0`) on the world of
`RE-010-node115-spot-whole-call`, and with it the spot twin on this world.
