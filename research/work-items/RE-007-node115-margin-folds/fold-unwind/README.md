# RE-007 #3916 — Margin fold unwind records and deficit cleanup

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `469c4b5f3b82550a7c2fd9f3eff88dec20600160`. Static observation.
The parent Rust margin comparisons left unwind metadata unmeasured.
Can we reproduce it and identify the cleanup edge for every deficit call?

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7, GNU nm and readelf 2.42,
rustc 1.95.0 (59807616e, LLVM 22.1.2). Use the two fresh locked offline
ThinLTO builds and test command in ../available-placement/README.md.
The parent harness and lockfile hashes are checked against ../records.json.
No captured code executes.

```bash
d=research/work-items/RE-007-node115-margin-folds
p=$d/fold-unwind
python3 -B "$p/check.py" work/riskfold{1,2} >work/unwind.json
cmp work/unwind.json "$p/result.json"
for q in available-placement deficit-placement totals-placement; do
  f=check
  if [[ $q = totals-placement ]]; then f=replay; fi
  python3 -B "$d/$q/$f.py" work/riskfold{1,2} >work/"$q".json
  cmp work/"$q".json "$d/$q/result.json" || exit 1
done
```

## Evidence

Change types: non-ui

Test results: Two linked builds agree on all six records. The three
code replays reproduce the prior placed bodies byte for byte. Six tests
in the independent Rust harness pass. Only the offline harness was tested.

Proof of change: The following ELF virtual addresses identify complete
length-delimited records. FDE extents match the source symbols and
the parent target code windows. The CIEs are shared and counted once.

| Target record | Code VA | Before | After placement |
| --- | --- | ---: | ---: |
| FDE 0x1242204 | 0x3beb390 | 74/84 | 84/84 |
| FDE 0xe4ef18 | 0x3beb700 | 73/80 | 80/80 |
| FDE 0xe4ef68 | 0x3beb980 | 73/80 | 80/80 |
| CIE 0xca6ed8 | available and totals | 24/24 | 24/24 |
| CIE 0x103d604 | deficits | 28/32 | 32/32 |
| LSDA 0x2f6d7c | deficits | 27/27 | 27/27 |

Runtime logs: result.json preserves raw records, old/new displacements,
placed bytes, target cleanup instructions and all nine call sites. Each
of 327 single-byte flips breaks equality. Changing the first pad to
the second valid instruction boundary fails the independent call map.

## Interpretation and limits

The FDE CIE pointer is a backward distance from +4. The function and
optional LSDA fields are relative to +8 and +17 respectively. The zPLR
CIE uses a signed indirect PC-relative personality pointer at +19.
The source slot resolves to rust_eh_personality. The target slot
0x64efa28 resolves through RELATIVE to 0x5cad7b0, also 1439 bytes.
Personality identity remains inferred. Placement uses observed record
addresses, no masks. This does not predict section layout.

The cleanup-only LSDA covers four ranges. Totals, overflow reporting,
first growth and conversion failure enter 0x3beb6d4, a short jump to
0x3beb6d6. Tree iteration, isolated available margin and subsequent
growth enter 0x3beb6d6 directly. The cleanup skips freeing zero capacity,
otherwise passes capacity times 48 to the deallocator, then resumes
unwinding. Neither cleanup call has a local pad. Call names follow the
adjacent deficit-placement evidence. No inference that every call throws.

No new code window or gate. The 27-byte LSDA is a candidate for data
coverage after checking overlap. Treat the shared CIEs separately.
Personality code, full unwind index and whole ELF identity remain open.
Next compare the deficit consumer's landing pads against these ownership
transfers.
