# RE-007 #3916 · Scaled value and open interest cap decisions on #115

Worker part-risk-49, risk. Linux x86-64 base
`2c805381113feb492106d1a1f7125d14f4204835` plus this packet and
[`cap.rs`](../../../src/node115-risk-oracle-scaled-value/cap.rs).
Only static analysis of `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Independent MIT Rust. The compiler's alloc search retains MIT OR Apache-2.0.

## Question and scope

Can the assigned Rust produce the direct search edge, and do both callers at
0x55bbddd and 0x55bc86d consume its result like the [earlier cap
resolver](../RE-010-node115-set-oi-caps-resolve/)? The resolver accepts an
external current interest result. The new standalone Rust module instead
calls the assigned main.rs directly. Its SmallMap and ValueBook use std.
The crate's opaque/lib.rs is empty. No Cargo graph changes. The reconstruction's
main only retains a function pointer. The new module is tested separately
and has no production wiring.

The current catalogue registers 0x4485840 as
node115-risk-oracle-notional-4485840 and 0x45547e0 as
node115-foundation-map-search-45547e0. No address seeds. Neither caller
clone has a registered full body. This extends the [scaled helper](../RE-007-node115-risk-oracle-scaled-value/)
and [notional](../RE-007-node115-oracle-notional/) comparisons.
No additional complete text window or milestone is claimed.

## Observations and placement assumptions

The verifier reads actual PC-relative .eh_frame records, checks CIE pointer
encoding, decodes each full range and checks in-range direct branch boundaries.
See [raw.log](raw.log) for FDE coordinates, body hashes, disassembly, emitted
hex and RELA fields. With one codegen unit the original out-of-line search
was 291 bytes versus 289. ThinLTO with the original hint retained a five-byte
wrapper. The replay changes only that wrapper's inline hint in a scratch
copy of the pinned Rust. It then observes a direct PLT32 to the alloc symbol
whose complete 289 bytes agree. The 351-byte parent still has 341 raw
equal bytes and 339 fixed bytes. All ten raw differences are listed.

The following bindings are hypotheses checked against disjoint evidence.
The verifier compares each signed field with its destination plus the ELF
addend (-4) minus its field VA. It never fills in object bytes.

* +240 PLT32 uses the direct search call in the [price lookup](../RE-004-i3908-assets-rebuild-price-lookup/)
  at 0x3c488bb. Identical search bodies exist elsewhere, so bytes alone
  cannot select 0x45547e0.
* +341 PC32 uses the next FDE record at 0xebcc74. This peer reads the
  same +0x158 and +0x150 fields and passes 0x648ba20 to the bounds panic.
  There are 19 RELATIVE records with the same oracle.rs path and 433:18.
  The object record carries probe.rs 75:27. This is a logical binding,
  with a genuine source metadata difference.
* +347 GOTPCREL uses the unique RELATIVE slot for the matching registered
  core panic_bounds_check symbol. Its 61 bytes agree with the independent
  linked core witness. The slot is also used by the row peer.

The scaled FDE's range and unwind instructions agree after accounting for
the CIE back reference and PC-relative start. The search object adds four
zero padding bytes and a different record length. No whole-link identity.

## Caller observations and Rust interpretation

The three 2691-byte ranges call through RELATIVE slot 0x64e7ca0. The
45 instructions from call minus 48 through argument preparation agree
after comparing relative branch offsets and resolved RIP destinations.
The first caller passes the result to 0x2dbefa0, the other two to
0x4dd3d10. The half-limit error uses the same 68-byte message with tag
0xf0, at different data addresses in the two groups.

The inferred optional cap bypasses the lookup when absent. A present
unsigned cap must be below floor(u64::MAX / 20) and at least 1,000,000.
A failed product and a cap below the signed threshold reach the same
error. CVTSI2SD rounds the signed product, MULSD halves it and CVTTSD2SI
truncates. For every i64 input the half is finite with magnitude at most
2^62, inside all observed conversion guards. Rust assumes default rounding.
At 2^53 + 3, the minimum passing cap is 2^52 + 2. Tests cover both sides
in a wrapped ring and a multi-level tree, local row aliases, missing keys,
negative factors, overflow, the valid i64 minimum, bypass and bounds panic.
Rejection names are inferred. No claim about physical units, full caller
identity, insertion, or target execution.

## Evidence

Change types: non-ui

Test results: On the base above with these changes, rustc 1.95.0, Capstone
5.0.7 and pyelftools 0.32, three Rust tests and five existing pytest cases
passed. Two offline replays agreed byte for byte. make doctor passed.
make verify stopped on an unrelated packet digest for
`src/node115-agent-erase-state/nonce.rs`. The earlier f7af0efa5b checkout
stopped on `../../../tools/node115_lu_bintableinit_caller_6sites.py`.
No full-suite result.

Proof of change: The direct call and both additional caller gates are
checked alongside the connected Rust tests. The verifier rejects separate
corruptions of the multiply opcode and call displacement in sample data,
and rejects an alternative equivalent Location placement.

Runtime logs: [raw.log](raw.log) includes the exact rustc invocations.
From the repository root run

```sh
make doctor
make verify
p=research/work-items/RE-007-node115-part-risk-49-proof
python3 "$p/verify.py" > work/risk49-replay.log
cmp "$p/raw.log" work/risk49-replay.log
python3 -m pytest -q tests/test_risk_oracle_scaled_value_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
