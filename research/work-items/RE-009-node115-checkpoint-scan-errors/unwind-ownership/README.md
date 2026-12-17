# RE-009 #3910 checkpoint scan ownership during unwind

Storage, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 7b1575460db65981f2b7b7b0c2d31c869e8ca31c. Static ELF VAs.
The parent packet established the normal scan, exact selection and error
formatting. This adds the FDE to LSDA mapping and cleanup call order.

## Evidence

Change types: non-ui

Proof of change: The exact selector [0x4468c20,0x4468e26) points to 0x33a6f8.
Only the second of its two calls via 0x64df9f0 has local error cleanup.
At 0x4468dff the error is already held in r15. Landing at 0x4468e0d calls
through its first table slot before 0x63f0a50. A second unwind at 0x4468e16
selects 0x4468e20 (action 1), through the panic-in-cleanup slot.
The entry call at 0x4468dbc has no local pad.

The scan [0x4468e30,0x44699c0) points to 0x33a71c. The two regular-file calls
0x44692a6 and 0x4469308 enter 0x446992c and 0x4469923. Both test capacity at
rsp+20 and use r15 as the pointer. Growth at 0x4469389 enters 0x4469911
using r12 as capacity instead. Both forms conditionally free at 0x446993e.
The remaining cleanup order, interpreting the parent's stack layout, is

1. Conditional rejected references buffer release (capacity times eight).
2. Accepted rows at rsp+68 via 0x44ddae0, then canonical strings at rsp+90
   via 0x44e2d50. The no-complete error constructor at 0x4469535 still owns
   both vectors. The no-heights constructor at 0x44696e3 skips to canonical strings.
3. Original listing tree at rsp+a8 via 0x392f780. Height production at
   0x4468ff1 enters here. Nested unwind at 0x4469990 selects 0x44699ba.
4. Conditional outer allocation release, then transfer to 0x63f0a50.
   Directory listing at 0x4468eae enters this last phase directly.

Test results: PASS on Linux x86-64. Run from root with Python and Capstone versions in the log.

```sh
p=research/work-items/RE-009-node115-checkpoint-scan-errors/unwind-ownership
python3 -B "$p/routes.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [Raw tables, calls, cleanup instructions and controls](offline.log).
All 4 + 25 call-site rows decoded. Eight scan sites checked across
both branches of each conditional release, plus selector and nested
routes. Twelve wrong decoded pad assignments rejected. All three existing
linked Rust dependency bodies (440 bytes) reproduced raw without masks
from the registered build outputs. No new compiled window, build or gate.
The Vec element names are layout inferences. Static paths need not all be
reachable. No forced failures, captured execution, full exception personality
or payload validation. Next compare both inline exact scans' exception tables
and cleanup destinations.
