# RE-002 #11363 Automatic fractional precision in six Chrono formatters

Foundation dependency, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision eb6b73f0e3312570e2d6858869942c0de10380b6.

## Evidence

Change types: non-ui
Test results: Python 3.12.3, rustc 1.95.0 (59807616e), rust-lld 22.1.2 and readelf 2.42. Two builds per width agreed. The independent arithmetic check passed all one billion subsecond values.
Proof of change: The weekday and month comparisons left the 30 bytes after each short month pool open. Six new raw .rodata windows match all 180 bytes with no masks or overlaps against 33,149 base data records.
Runtime logs: records.json gives ELF VAs, FDE bounds, target instruction bytes, object relocations, linked.hex offsets, hashes and counts for widths 0, 3, 6 and 9. Only the new Rust check runs.

## Reproduce

From repository root with the sibling chrono-long-months prerequisites available, including the ordinal and short month records, run

```sh
make fde-index
p=research/work-items/RE-002-node115-data-objects/chrono-fraction-output
python3 "$p/replay.py" > work/fraction.json
cmp work/fraction.json "$p/records.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

At 0x150fedc the first body reads a u32 from RSP+0xec. Zero jumps past output to 0x1510a90. Two wrapping products followed by rotates and unsigned comparisons pick the million and thousand divisors in that order. The scaled results at 0x15103e5 and 0x1510a47 use widened products and shifts. The fallback keeps the original value. CHECK compares this instruction model with remainder and division for every input in 0..1000000000. This range is a subsecond interpretation, without a claim about upstream validation.

All 18 arms form an argument with the same GOT load resolving to 0x1688a20 and call through 0x64df6f0 resolving to 0x1680500. Both destinations start indexed FDEs. RDX selects the template and RCX points at the argument. The sibling build routine runs rustc --crate-type=lib --emit=obj -O and rust-lld -flavor gnu -shared -Bsymbolic with each template placed at its observed VA. Three independent write! probes generate the pool in width order. No Cargo dependencies. The width-four probe differs from all three and both endpoint flips per window fail equality.

## Results and limitations

Propose the six records.json windows for dependency review. No code, GOT, vtable or whole-link credit. Writer identity and error handling remain open. Next compare the source location relocations for the exceptional paths of these FDEs.
