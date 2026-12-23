# RE-012 #3911 transport | What tick reaches timer insertion?

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on b7c77ee10c6e5eb5212efa3bbcd372419c3abc8e. Changes confined to this packet.

## Evidence and comparison

Previously the reader replay scripted poll and wheel-unlink supplied a key.
Here trace.py checks the poll wrapper's slot 0x64e0858 resolves to
0x5cf2d30 and its direct call at 0x5cf2e46 targets 0x5cead40. See
../deadline-race for the reader edge. run.log gives exact ELF FDE spans,
SHA-256 values and the complete 309-byte conversion disassembly.
The offline interpreter starts at conversion, includes subtraction at
0x5c84210 and records the four arguments at the tail jump to 0x5cea7c0.
It checks driver selection (+576 or +352), lock (+80) and links (+16).

At 0x5cead70 the carry threshold is 999000001 ns. The input gains
999999 ns before subtraction. Negative differences select zero. The
high product and low unsigned comparison cap the result at 2^64-3.
model.rs instead subtracts absolute nanoseconds in u128 and rounds
up by integer division. All 78 rows matched, including past deadlines,
submillisecond offsets, second rollover and saturation. Columns give
tag, deadline seconds and ns, origin seconds and ns, observed tick.

Three in-memory immediate decrements changed results. At 8.999000002
against 8.000000000 the carry mutation initially gave 1000 both ways.
Moving origin forward 1 ns exposes 999. An earlier probe at 8.999000001
underflowed the mutated fraction and yielded 5294, excluded as invalid.
An initial wrong mutation offset 0x5ceae1b hit the operand encoding
and halted the interpreter. The retained cap probe changes only the
immediate at 0x5ceae1c.

## Reproduce from repository root

```sh
set -eo pipefail
q=research/work-items/RE-012-i3911-frame-reader-replay/install-tick
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/run.sh" | diff - "$q/run.log"
```

Versions in run.log. Two independent builds reproduced the same rows.
Standalone Rust only, no dependencies, captured execution, normalization,
compiled identity, unwind or panic coverage, registration or gate.
Next connect the first pending read through lazy entry creation to this jump.
