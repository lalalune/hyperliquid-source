# RE-004 #3908 weighted asset amounts after U256 conversion

Assets, Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Independent MIT Rust
in `src/node115-u256-decimal-scale/src/lib.rs`. The parent RE-007 packet
identified three more scaler references but left their records unresolved.
RE-004 covers their shared asset arithmetic here. No gate requested.

## Evidence

Change types: non-ui

Proof of change: The base ended at scale_amount. scale_row now projects
all four active fields passed through RCX for an in-bounds token.
[Disassembly](offline.log) covers image VA [2c736e0,2c738a5),
[5488110,54882da), [548b250,548b41a) in hex.
[Actual FDEs and relocation](bounds.log) enclose these cuts and bind the
three indirect calls to 434f910. Text file offsets subtract 1000 hex.
Read-only data VAs equal file offsets.

The first loop bounds-checks against +b8 and indexes +b0 with stride 158
(hex throughout). Only tag 1 at +12c proceeds. The byte at +141 passes
through BL or BPL into SIL. Only result tag 1 from 4345480 supplies the
32-byte scratch copy. The scaler checks its signed exponent, narrows the
result and returns tag 1 before the multiplier test. The parent packet
documents its mutation and refusal boundary.

At 2c737d4 the 1.01 constant is the left operand. JB skips above-limit
and unordered inputs. PUNPCKLDQ and SUBPD construct two exact partial
values with biases 2^52 and 2^84. ADDSD rounds before MULSD.
JE after comparison to positive infinity also catches unordered products
(0 times negative infinity). Negative products clamp to zero. The strict
amount bound times 1.01 stays below 2^64. Default IEEE rounding assumed.
The stores at 2c73874..2c7388a supply amount, opaque bits, truncated
adjustment and the original byte from +98 at offsets 0,8,16,24.
The two other loops store the same fields before calling 4dd2240 instead
of 2dc53e0. Field names are inferred. Units and flag meaning remain open.

Test results: [offline.log](offline.log) records 3,761 published rows and
3,782 skips at each of two compiler settings. The Python oracle uses
unbounded integers and the two native constant lanes. It covers every
exponent byte and tag, strict bound neighbors, missing decode, subnormal,
NaN, infinities, adjacent multipliers and rounding above 2^53. Each
inverted multiplier branch fails the cut hash. No masks, compiled byte
comparison, registration or whole-function coverage claimed.

Runtime logs: [static and offline results](offline.log). No captured execution.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7, GNU binutils 2.42
and rustc 1.95.0 on Linux x86-64, use the existing dependency-free lockfile.

```sh
p=research/work-items/RE-007-node115-u256-decimal-source/metadata-weighted-rows
b=artifacts/node/115/hl-node
readelf -wf "$b" | grep -E 'pc=0+(434f910|2c71eb0|5486720|54897e0)\.'
readelf -rW "$b" | grep '64e7ec0 '
readelf -WS "$b" | grep -E ' \.text | \.rodata '
python3 "$p/replay.py" | diff -u "$p/offline.log" -
cargo test --offline --locked --manifest-path src/node115-u256-decimal-scale/Cargo.toml
```

Both builds execute only the reconstructed Rust. Unresolved work includes
the decoder, iterator, out-of-bounds path, publication helpers and unwind
effects. Next trace the flag-dependent accumulator after publication.
