# RE-011 #3918 · Where does the reserve personality dispatch?

Base `08ced100c3eefbab4378d21f82b663c1f1262c89`.
HyperEVM (evm), Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs. No target execution.

## Reproduce

Use both [locked offline Rust builds](../transient-insert-3918/README.md)
with rustc 1.95.0 (59807616e), Python 3.12.3, pyelftools 0.33 and
Capstone 5.0.7. From the repository root run

```bash
q=research/work-items/RE-011-node115-journal-checkpoint-revert/reserve-unwind-dispatch-3918
python3 -B "$q/dispatch.py" work/i3918build work/i3918b >work/dispatch-3918.json
diff -u "$q/results.json" work/dispatch-3918.json
```

## Evidence

[The CIE comparison](../reserve-personality-3918/) stopped at the
personality entry. Replay that selection and compare the linked Rust
standard library code reached from the three journal reserve frames.
[Offline results](results.json) give both bodies, RIP displacement
offsets and endpoints, switches, callback methods and import names.
Both builds agree. This is a separate linked comparison from the
existing foundation record node115-std-5cad7b0.

| Target FDE range (exclusive end) | Raw equal | RIP disp32 fields |
|---|---:|---:|
| 0x5cad7b0..0x5cadd4f | 1395/1439 | 13 |
| 0x5c824f0..0x5c824fc | 9/12 | 1 |
| 0x5c81930..0x5c8193c | 9/12 | 1 |
| 0x5c82500..0x5c8250c | 9/12 | 1 |
| 0x5c81940..0x5c8194c | 9/12 | 1 |

## Comparison and interpretation

All 1487 bytes match after replacing only decoded RIP disp32 fields
with target-layout displacements. Check destinations separately.
The first three switch bounds follow the unsigned comparisons at
0x5cad848, 0x5cad8a7 and 0x5cada13. The last dispatch and search
return array use the five action indices in r10. For tables at
0x948cc0, 0x948cd8, 0x948d0c and 0x948d40, 0/148 raw bytes agree
but all 37 signed table-relative destinations agree as offsets from
the respective function entries. Each table rejects a substituted
first entry that still lands on a valid instruction. The 20 bytes
at 0x94a8c8 match directly (8, 8, 6, 6, 3).

The first switch indices 2 and 3 select offsets 180 and 219.
These paths load 0x64c3a88 and 0x64c3ab8 respectively before the
call at 0x5cad896 via +40. Both 48-byte tables match raw and
remain indistinguishable if exchanged. Resolve RELATIVE writers at
+24, +32 and +40 in each image. The latter two alias, and the
methods tail-jump through distinct GLOB_DAT slots. Exchanging
tables reverses GetTextRelBase and GetDataRelBase, failing import
identity. These are alternate encoding paths. The observed reserve
LSDAs use omitted LPStart, so no assertion that they take either arm.

All seven unwind imports agree by relocation kind and symbol name.
SetGR is loaded once and called twice before SetIP. The final panic
edge agrees by writer endpoint, linked symbol and size only.
No versioned provider, panic body, runtime outcome or full identity
claim. Shared standard library code merits no new EVM text credit.
Review the two callback tables for overlap before data registration.
Next relate the actual reserve action bytes to the five return cases.
