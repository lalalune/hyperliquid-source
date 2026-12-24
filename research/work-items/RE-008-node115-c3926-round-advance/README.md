# RE-008 · #3926 · HotStuff round advance (0x2e19920)

- Component: consensus. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Question: what source compiles to the state transition that a quorum or timeout certificate triggers?
- Claim status: observation for bytes, destinations and data; inference for names and source shape. No gate is
  requested.

## Findings

The whole #115 FDE is equal outside relocation fields, and equal in full after S + A - P.

| Function | Bytes | Raw equal | Relocations |
|---|---:|---:|---:|
| 0x2e19920, advance the round | 2,040 | 1,912 | 32 |

The behavior agrees with the [emulated vectors](../RE-008-node115-advance-round-emulation/README.md). New here:

- The next vote time at state + 0xb90 is a chrono date and time: the clock at + 0xb9c plus 0.05 s if the byte at + 0xbd4
  is set, else plus zero. Nanoseconds that do not fit `i64` become `i64::MAX`, and a date overflow gives
  `NaiveDateTime::MAX` (12 bytes at 0x4679d0).
- The two timers at + 0xa88 and + 0xaa8 are a period, a boxed tokio `Sleep` and an armed flag. A restart calls
  `Sleep::reset` with now plus the period and panics on overflow at `node/src/consensus/timer.rs` 23:90.
- A timeout certificate is 0x90 bytes: a ring or tree of 96-byte rows, nine words, a `Result` of a vector of 104-byte
  rows or a boxed error, and two words.
- The shared mark is only raised: a stored round above the certificate's leaves it alone.

## What decided it

| Change to the model | Effect |
|---|---|
| delay computed before the clock is read | 2,040 bytes, different instructions |
| `VecDeque::new()` for the empty ring | 2,040 bytes, different instructions |
| selection error matched as `_`, not bound | 1,984 bytes |

These are controls in the verifier, which also has two semantic ones. 4, 8 and 16 codegen units all matched in the search.

## Limits

- Proposer selection, the round event log, the counters and the drop functions are stand-ins. Only their arguments and
  addresses are compared.
- Opaque state words are padding in the model. The meaning of the byte at + 0xbd4 is inferred from its one use here.
- Unwind tables are not compared or registered.

## Reproduce from the repository root

Needs rustc 1.95.0, cargo, pyelftools and the vendored crates. No registry, network or captured execution.

```bash
P=research/work-items/RE-008-node115-c3926-round-advance
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/verify.py"
```

[validation.txt](validation.txt) is its output: two independent builds, 2,040 one-bit corruptions, two constants and five
source edits that must not match. [Source](source/server.rs), [comparison](records.json), [unlinked body](rebuilt.hex).
