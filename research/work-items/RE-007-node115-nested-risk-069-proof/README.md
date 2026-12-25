# RE-007 #3916 · Scalar sources for node #115 ntl_share_l1

Linux x86-64, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Only this directory changes. verify.py checks producer and consumer instructions,
offline.log records its output and MANIFEST.sha256 authenticates those files and
this README. No captured execution, new compiler output, masks or gate changes.

## Question and prior evidence

[Collector](../RE-007-node115-notional-collector/README.md) identifies the
three frame cells but leaves their sources open. [Available margin](../RE-007-node115-risk-available-margin/README.md)
identifies the nested totals call. [Share](../RE-007-node115-risk-ntl-share/README.md)
and [placement](../RE-007-node115-part-risk-04-proof/README.md) cover the leaf.
This proof connects both calls to the three cells, including survival across
return-buffer reuse. The Rust reference is share in src/node115-risk-ntl-share/l1,
with ntl_share_qtys providing the conversion. anchor is a harness and quantity_alert
a stand-in. Neither supplies the production inputs.

At origin/main 35e1f98ed210f6f29a098700b47c42a10d8479a0, the registered
available, totals and share rows have 55/626, 48/994 and 52/548 raw differing
bytes respectively, with 56, 48 and 56 relocation-field bytes. These are the
catalogue comparisons before any independent placement. No row starting at
0x4473d10 or 0x3db8470 was found there. This is a data binding candidate
for the coordinator, adding zero window memberships or byte identity claims.

## Observations

All offsets below are relative to the 0x4473d10 frame's stable RSP unless
qualified. Select tag [rsp+0x1a0] = 0, zero global test at 0x4474518,
nonempty nonwrapping flat span and eligible first row. Assume normal returns,
nonnegative requirement, representable subtractions, valid product, nonzero
denominator and an in-range ratio. The verifier follows these CFG choices
statically, without asserting a runtime frequency or constructing a user state.

1. At 0x44744d6 RDI is saved at +0x2b8. 0x4474504 calls through
   0x64e8bb0 to 0x3beb700. The tag differs from one, so 0x3beb720 branches
   to 0x3beb7ba. The inner call at 0x3beb7cf uses the saved RDI value via
   R15 as RSI, EDX zero, ECX zero and a local return buffer. Call this
   four-word result A. The normal subtraction at 0x3beb7eb returns
   A[0] − A[1] in RAX, saved at +0x3f8. The low bit of BL is clear,
   selecting 0x4474929.
2. 0x447494b issues a separate call with RSI reloaded from +0x2b8, EDX
   and ECX zero, R9 from +0x2a8 and output at +0x50. Call this result B.
   Both totals calls resolve through RELATIVE slot 0x64e6d20 to 0x3beb980.
   Its normal epilogue stores the local stack head, RBP, R14 and the
   next stack word. The owner copies B[0] and B[2] out at 0x4474951..0x447496b
   before overwriting all four words with iterator state.
3. The 14 eight-byte stores at +0x50 through +0xb8 include the captured
   addresses below. 0x4474a92 passes +0x50 to 0x3db8470. Its +0x48
   context starts at owner +0x98. The collector stores this pointer at
   its own RSP+8 and passes the slot's address through R14 to RSI at
   0x3db8525. The leaf loads R12 from [RSI] at 0x44dcf8e.

| Leaf load | Context | Owner cell | Source | Inferred role |
| --- | --- | --- | --- | --- |
| 0x44dcfeb | +8 | +0x230 | B[2] | unsigned total, zero test before division |
| 0x44dd048 | +0x18 | +0x3f8 | A[0] − A[1] | signed available margin scale |
| 0x44dd0d7 | +0x20 | +0x1e0 | B[0] | initial balance, debited at 0x44dd0e8 |

Names and economic meanings are inferred. In particular R8 is caller-saved
and is not reinitialized before the second call on this path. Do not collapse
A and B into a single result. No equality or inequality of their values is
proved. The later inlined loop, alternate branches, aliasing beyond ordinary
ABI/borrow assumptions, internals of the totals fold, units and whole-function
identity remain outside this proof.

## Evidence

- Change types: non-ui
- Test results: Linux x86_64 Python 3.12.3, base 7f21f18d2f99514a8d8d5c84635931ecb883bada
  plus this packet. make doctor passed. make verify stopped at
  `verify_packets: Packet file digest mismatch: tools/blob_file_report_115.py`
  before packet creation. Boat's automatic fast-forward aborted with unrelated
  dirty files. This does not establish a failure on clean main.
- Proof of change: replay below checks five actual pcrel FDE extents, selected
  CFG paths, two GOT slots and three scalar bindings. Controls redirect the
  totals RELA addend in a private data copy and swap two recovered capture
  offsets. Both must fail for their specific reasons after digest verification.
- Runtime logs: [offline.log](offline.log), static offline only.

```sh
p=research/work-items/RE-007-node115-nested-risk-069-proof
python3 "$p/verify.py" > work/069-replay.log
diff -u "$p/offline.log" work/069-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
