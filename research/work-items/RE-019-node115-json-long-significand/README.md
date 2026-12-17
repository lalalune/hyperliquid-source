# RE-019 · Node #115 JSON long significand fallback

- Component: storage and serialization, selected JSON number reader.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`. Coordinates are original ELF virtual addresses.

The [integer reader](../RE-019-json-u64-reader-115/README.md) and [number tail](../RE-019-json-number-tail-115/README.md) recorded overflow call sites and treated their targets as supplied. The ordinary exponent handoff in [#8023](https://github.com/lalalune/hyperliquid-source/pull/8023) uses a separate entry at `0x3ef2820`. This packet follows the retained coefficient and cursor once appending a digit would exceed `u64::MAX`.

- The integer reader calls `0x64e1340` → `0x5c51b90` at `0x3ef252d`. The fallback consumes the remaining whole digits. Their count becomes a positive decimal scale because the digit places precede the radix point. The retained coefficient is unchanged.
- A dot after the overflowing whole number calls `0x5c50e60` at `0x5c51d26`. A fractional digit that fits the retained coefficient is appended and reduces the scale by one. If another digit would overflow, the dotted reader tail-calls through `0x64e1338` at `0x5c510a4`.
- The ordinary fractional number tail also calls `0x64e1338` → `0x5c52460` at `0x3ef23d5`. This fallback consumes the remaining fractional digits without changing the retained coefficient or its scale. It leaves the first non-digit at the cursor. Without an exponent marker, both paths use the existing unsigned coefficient to binary64 conversion and table scaling. With `e` or `E`, they forward coefficient, scale, sign and unconsumed marker to `0x5c515f0`.

`18446744073709551616.57e0` demonstrates both handoffs. Dropping the whole digit `6` leaves coefficient `1844674407370955161` and scale 1. Appending the fractional digit `5` reaches `u64::MAX` and scale 0. The next digit `7` is consumed without changing either. At `e`, the separate exponent entry receives `u64::MAX` and scale 0.

The code reports the float bits, a logical parse error with its absolute cursor, or the next exponent arguments. The first dot without a digit yields code 5 at EOF or code 13 at the following byte. Float overflow uses code 14. Digits discarded at either boundary can limit precision, and the implementation comparisons use native-style scaling rather than arbitrary-precision float parsing.

## Reproduce

```sh
python3 -B research/work-items/RE-019-node115-json-long-significand/verify.py
python3 -B -m unittest tests.test_re19_json_long_significand_115
python3 -B research/work-items/RE-019-node115-json-long-significand/compare.py
```

[Instruction windows](windows.txt) and the verifier bind both prior caller edges, the dotted whole continuation, three separate transfers to the later exponent entry, and the 309-entry scale table. Six indexed FDEs match their recorded body digests. All 19 local operand/transfer mutations fail their selected checks. The supporting data is read from the ELF. The target and its instructions are neither executed nor emulated.

The independent comparator builds a Rust probe using the repository-pinned serde_json 1.0.154 from `src/node-runtime/vendor`. It matches every float bit and end cursor for 4,096 deterministic cases across whole overflow, dotted whole overflow, long fractional values, and deep underflow. This independent comparison uses a different released library revision and is paired with rather than substituted for the native static evidence. Four focused tests include syntax error cursors, sign, precision and exponent handoff. Python 3.14.7, Apple LLVM objdump 21.0.0, GNU readelf 2.47.20260726 and Rust 1.95.0 were used on arm64 macOS.

The model covers finite ordinary buffers and signed i32 scales. Native error object layout, oversize buffer arithmetic, running the transferred exponent path, and full JSON or checkpoint equivalence remain open. No component gate changes.
