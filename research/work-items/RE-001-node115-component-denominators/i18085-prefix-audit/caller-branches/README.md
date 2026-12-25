# RE-001 #18085 — Who consumes the visitor result lost after byte six?

Foundation to action-wire, static observation on Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 65907f52366ee9ab2aa1480ae310f528ecaaa311. Only this evidence directory changes.

## Reproduce

From the repository root with Python 3.12.3 and Capstone 5.0.7, assertions enabled.

```sh
set -eo pipefail
p=research/work-items/RE-001-node115-component-denominators/i18085-prefix-audit/caller-branches
PYTHONPATH=tools python3 "$p/check.py" | diff -u "$p/raw.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The script checks the parent links.log by replay, then scans .text for E8 rel32
operands targeting either entry and checks each hit by full linear decoding
from the containing FDE. No runtime, indirect caller census or reachability claim.

## Evidence

All addresses are VAs. The six-byte prefix alone omits both the zero return
at +14..+17 and the mismatch path. Four call sites consume that distinction.

| Caller FDE start | Calls | Visitor | Test R15 | Nonzero join | Zero path formatter |
|---|---|---|---|---|---|
| 0x2024570 | 0x2024a56, 0x2024af1 | 0x2888ab0 | 0x2024aa1 | 0x2024932 | 0x2e31fb0 |
| 0x3a7d0d0 | 0x3a7d5b6, 0x3a7d651 | 0x445c3e0 | 0x3a7d601 | 0x3a7d492 | 0x46f32c0 |

On normal return each site saves RAX in R15. The first path calls a direct
helper and the second conditionally calls through memory before testing R15.
Assuming ordinary callee preservation, a successful time comparison here
feeds the duplicate-field diagnostic. Zero falls through to a four-byte
slice at 0x459e8c and template at 0x43351a. Each formatter is also the one
called on that visitor's unknown-field path in ../links.log. A nonzero
result skips duplicate formatting. No claim about all uses of the field,
the value returned by the unknown-field helper or actual rendered output.

## Implementation and comparison

Both complete 1836-byte callers replay against the existing compiled Rust
RE-002-node115-deps-wave-content u16 body at offset 87178. Pinned census.json
supplies relocation kinds and widths. Each has 1614 raw equal bytes and
1588/1588 equal outside 62 four-byte masks. raw.log lists offsets and
focused disassembly. No rebuild. Flipping bit zero of the first call
displacement still qualifies but lands one byte before the visitor, outside
the FDE entry set. Inverting the result JNE fails even masked comparison.

## Results and limitations

The previous prefix probe lost 28 bytes per visitor. These caller edges
show the downstream effect without creating any partial registration.
Base census replay found 24125 exact registry intervals and 1783 absent,
zero partial among 25908 eligible. No denominator change or gate requested.
make doctor, make reproduce and 12 tests in tests.test_catalogue_inventory_packets
passed. make verify stopped at a pre-existing packet digest mismatch for
src/exchange/src/perp_trade_limits.rs. Next check whether the alternate
visitor beside each direct call has a distinct input representation.
