# RE-010 · Last two unmatched central transfer wrappers

Issue #3924, Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The question is whether the two central transfer entries still differ in
selection, branch targets or the bytes written to the error result.
The two independent builds for each entry use the existing
[SendAsset harness](../README.md), with [arm 29](spot.patch) or
[arm 82](hip.patch) as a separate root. The black-box callees model
interfaces, including the resolver slots. Their bodies are outside the comparison.

| Arm | Linked FDE, end exclusive | Raw equal | Equal outside ELF fields | Remaining |
|---|---|---:|---:|---:|
| SpotSend | 0x2c09980..0x2c09fed | 1,521 / 1,645 | 1,519 / 1,569 | 50 |
| Hip3LiquidatorTransfer | 0x2c0cb20..0x2c0d184 | 1,523 / 1,636 | 1,521 / 1,564 | 43 |

## Observed instructions and local effects

* The central calls at 0x2bdaff5 and 0x2bdab62 enter the measured FDEs.
  The lookup slots at 0x64e50f8 and 0x64e6a68 resolve to 0x46dbba0
  and 0x446af70. The two admission calls in each build go to
  0x2c202b0 and 0x2c206b0 before the respective handler.
* At 0x2c09c86 the node forms the collector result address before
  writing the token selector and two absent endpoints. Rust forms the
  address last. At 0x2c09e66 the node writes the pointer and length
  before capacity, while Rust writes capacity first. The store sets
  coincide. The inputs to each instruction are unchanged by the others.
* At 0x2c0cdda the node branches on unsigned length below 101. Rust
  branches on unsigned length at most 100. These predicates agree over
  the entire u64 domain, including 100 and 101. Both reject to error
  0x158. The flags after the branch can differ.
* At 0x2c0cfca the node copies the upper word of the six-byte header
  before the lower dword, using ECX. It writes AX last. Rust first
  saves AX and then uses EAX to copy the dword and word. Both copy the
  same qword and 16-byte block, then write tag 15 to the output at
  0x2c0cff4. The shared epilogue reads neither scratch register.
  This establishes the returned bytes for disjoint valid stack and
  output memory. Scratch registers, exceptional memory faults and
  observations of intermediate writes are outside that claim.

## Evidence

Change types: non-ui

Test results: [Offline replay](comparison.log) checks two independent
dependency builds, the call sites, FDE extents, every reference and the
four instruction ranges. No local jump may enter the interior of a
changed range. The checks reject six changed operand bytes per entry.
The [selector integration test](../../../../src/action-dispatch/tests/selection_cleanup.rs)
also checks that empty names give exactly token 0 on arm 29 and DEX 0
on arm 82 for the specified fixture. See [Rust test output](../../RE-010-node115-dispatch-admission/freeze/tests.log).

Proof of change: [Records](records.json) contain every raw difference,
both instruction schedules and all 37 ELF operands. The only excluded
bytes in the relocation-aware comparisons are four-byte PC32, PLT32,
GOTPCREL or GOTPCRELX fields. Each has a checked symbol, kind, addend
and linked destination. Both whole-body comparisons still fail, so no
window or component gate is added for these two entries.

Runtime logs: [Offline results](comparison.log). No captured program ran.
Run from the repository root with Rust 1.95.0 and the locked dependencies
available offline. The build root may also point at two existing
`probe-1` and `probe-2` builds of the same harness.

```sh
p=research/work-items/RE-010-node115-send-asset-wrappers/transfer-residuals
sha256sum -c "$p/inputs.sha256"
python3 -B "$p/verify.py" --build-root work/RE-010-node115-system-bole-wrappers
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
