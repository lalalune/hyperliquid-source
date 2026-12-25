# RE-007 #3916 • node #115 side-margin predicate and placement

Worker new23-risk-535. Tested base `ad6844e07f14ab6dfd197ca8284240c0fc5a440e`.
Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. The executable test runs reconstructed Rust.

## Change and candidate

The previous RE-007-i3916-risk-side-margin-swap build left a first-byte
0xff predicate in its sink. That suppresses an ordinary all-ff key and
misses full-key exceptions. The new `sink/src/resolved.rs` crate root
connects the existing l1-shared nonce table to the original margin body,
using only set A. The table order follows the comparison sequence also
used in node115-risk-ntl-value-readers. The verifier checks it independently
against all 16 constant loads. The original sink still supplies quantity
diagnostics. The earlier manifest pins both original crate roots, so the
resolved variant is selected by the explicit rustc invocation in verify.py.
Default Cargo builds retain the old harness.

Coordinator candidate `node115-risk-side-margin-swap-4483920` in risk
covers [0x4483920,0x4483baa). Its object has 608/650 raw equal bytes,
602/602 outside relocations. All 42 differing bytes are explained by
12 independently placed fields, giving 650/650 with no masked bytes.
The connected predicate has 283/347 raw equal and 347/347 placed.
The existing l1-shared row already has full credit for that predicate.
No new extent, registration, gate, or additional predicate credit.

## Observed

* Decoded .eh_frame extents and complete linear instruction streams for
  the two functions and three disjoint peers are in the verifier. The
  trade-sizing FDE at 0x447fe90 references the predicate at 0x447ff23
  and the swap at 0x4480c14 through separate R_X86_64_RELATIVE slots.
  The swap passes RSI in RDI at 0x448393e. After the indirect call,
  test AL and JNE bypass the map lookup at 0x4483955 and reach XOR EAX,EAX
  at 0x4483b54 on true. This establishes a call edge, without claiming
  every path through the outer caller can reach it for an exempt key.
* For each ELF relocation the check compares the signed displacement to
  destination + addend - field VA. It compares every intervening byte
  directly. It never writes code bytes. The predicate uses unique
  16-byte-aligned .rodata matches for the compiler's .rodata.cst16
  literals. Alignment matters because two literals also occur unaligned.
* Direct IndexMap call destinations come from the three calls in
  0x4483860. That peer also supplies the bounds panic slot and location.
  0x4483500 supplies the reporter slot and two quantity locations.
  Location matching uses the object data relocation and the native
  relative pointer, comparing file basename, line and column. Build
  paths differ. The predicate GOT slot comes from 0x447ff23. No swap
  operand supplies a placement input. offline.log records object hex,
  relocation types, symbols, addends, destinations and selected disassembly.

## Interpretation and limits

Names, side labels, and economic meaning are inferred. This proves
placement given the FDE starts and peer bindings. It does not reproduce
a whole link, prove helper implementations, or compare unwind bytes.
The overflow reporter remains a counter. No changes to the position
arithmetic, harness anchors, vendor inputs, other packets or shared state.

## Replay from repository root

```sh
p=research/work-items/RE-007-node115-new23-risk-535-proof
mkdir -p work
python3 "$p/verify.py" >work/535-replay.log
cmp "$p/offline.log" work/535-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_BUILD_JOBS=2 python3 tools/run_tests.py --only tests/test_risk_side_margin_swap_115.py
```

The verifier builds both locked workspaces offline with two jobs and
rustc +1.95.0, including indexmap 2.10.0, hashbrown 0.15.4 and equivalent
1.0.2. check.rs tests missing asset, both sides and an overflowing
aggregate with a reporter count for 8 members, 11 other table keys,
1,280 one-bit neighbors and the all-ff key, plus an absent user.
The wrong-slot record and a truncated object input must fail comparison.

Three original tests passed. `make doctor` passed. `make verify` verified
39 imports then stopped on a pre-existing packet digest mismatch for
src/evm-rpc/src/handlers.rs on this base. Earlier at 989d665b6b it stopped
on src/node115-frame-stream/src/lib.rs. Neither file is in this change.
