# RE-004 #3908 · What balances feed the paired outcome minimum?

- Assets, Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference `d99a5fc8e4`. One assets window at 0x46de870. The caller, shared map routines, LazyLock support and reporting implementation receive no coverage credit here.

## Reproduce

From the repository root on x86-64 Linux with rustc 1.95.0, Capstone 5.0.7 and pyelftools 0.33, run

```sh
p=research/work-items/RE-004-pair-available-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
objdump -d -Mintel --start-address=0x46de870 --stop-address=0x46deb8f artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x420d4a0 --stop-address=0x420d5ee artifacts/node/115/hl-node
```

The script records the input hashes, compiler, full flags and locked offline dependency builds. Only Rust controls execute. The captured ELF is static input. To regenerate outputs use `bash "$p/replay.sh" --generate`, then `python3 -B "$p/census.py"` for the assets shard upsert.

## Evidence

Complete .text FDE [0x46de870,0x46deb8f), linked record 0xef7274, CIE 0xca6ed8. Caller 0x420d4a0 checks two quote results from 0x46dfab0 and compares the quotes. At 0x420d592 it reads indices at outcome+24 and +56. The call at 0x420d5b6 takes output in RDI, both indices via RSI, state in RDX and a 20-byte user via RCX. The return loads at 0x420d5bb and 0x420d5c0 lead to CMP and CMOVB. The caller saves the lesser unsigned value alongside the quote.

The function loads both indices before copying the user for the first lookup. It copies the user again at 0x46de9d1. Calls at 0x46de8ad and 0x46de9eb query the user map at state+0x370. Both check the lazy default at 0x64fd958, including the once word at +80, even on hits. Missing balances yield zero. Both the small ring search (0x45584b0) and tree read the first two words of the 24-byte balance. Ordered subtraction returns total less hold. Equality gives zero without reporting. If hold is greater, the call through 0x64e4ea8 receives zero and location 0x6487478 (`l1/src/qtys/impl_wei.rs` line 6 column 1). That leg becomes zero. The output stores at 0x46deafa and 0x46deafd preserve input order.

## Implementation and comparison

`balances.rs` reuses the independently authored user and balance layouts in RE-010-node115-system-full-balance-identity. Cell models two reads across the first call. The original Rust type is unresolved. The tracked-caller alert boundary records calls only in tests. The names total, hold and token follow the reused layout and the caller. Untouched fields and the logging effects beyond the boundary remain unresolved.

Two independent object builds must agree on the STT_FUNC extent, bytes, symbol relocations and unwind data. `bodies.bin` is the unlinked object function. `census.json` preserves raw comparisons, relocation addends, destinations, the caller sequence, CIEs and FDEs. CIEs match and FDE range and instructions match after header placement. No LSDA. Only the 20 relocation fields (80 bytes) are placed. 721/799 bytes match raw, 719/719 outside those fields and 799/799 after placement. Only this FDE matches among 49 equal-size text FDEs. The four references to the once word use +76 addends, the others -4.

The same build produces 289/289 raw for the deque search. It has 15 indistinguishable text bodies under this comparison and is bound by direct calls. The IndexMap lookup at 0x4716cc0 has 205 bytes versus 525 in this build. Its negative comparison is retained. Earlier registrations for the lookup, deque step, alert (0x4524e40) and initializer (0x3d25c00) are independent. The verifier checks the lazy initializer pointer, vtable header and both method targets, once and alert slots and both source locations. This leaves the full default object, vtable implementation, linked data and transitive helper identity open.

## Results and limitations

Five Rust controls cover absent users and tokens, full key width, swapped and repeated inputs, a wrapped ring, a multi-level tree, exact and excessive holds, both legs reporting and maximum unsigned amounts. The caller's minimum is checked statically. 1,088 byte flips and 20 destination shifts must all fail placement. No whole-ELF or component identity claim.


## Review fix, 2026-12-23 (assets lead)

Node 115 loads the Location `l1/src/qtys/impl_wei.rs:6:1` in 0x46de870: the track_caller alert of the checked
subtraction is attributed to a macro invocation on line 6, column 1 of that file. The harness had the subtraction
inline in `balances.rs`. It now comes from `impl_qty_sub!(Wei)` invoked at `l1/src/qtys/impl_wei.rs:6:1` (a `[path]`
module; macro and method names are provisional), and `replay.sh` passes `--remap-path-prefix PACKET/l1=l1`.
The built object lists `l1/src/qtys/impl_wei.rs:6:1`; bodies.bin and census.json are unchanged, and
`tools/panic_locations_115.py` reports 0 first-party Locations without harness code.
