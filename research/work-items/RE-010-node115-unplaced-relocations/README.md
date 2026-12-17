RE-010 · Unplaced bodies for placed action-dispatch windows
===========================================================

Component `action-dispatch` (#3924). Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only; no captured program ran.

Why: 17 windows (3,040 B) from ten earlier RE-010 packets were registered
with placed bodies: each relocation field (call rel32, GOT slot, vtable or
Location reference) was written from a destination read out of the target,
so those field bytes counted as raw-equal. That is target-derived credit
(audit rule g). This packet re-registers them honestly.

Method (`build.py`): for each window, zero the declared relocation
fields of the committed placed body; the result must hash to the rebuilt
compiler body sha256 that the owning packet recorded at compile time (all
17 do). That unplaced body (`bodies/START.hex`) becomes the window
source and the fields become declared relocations (`relocations.json`,
pointer `["records", i, "relocations"]`). The script also requires that
the unplaced body differs from the target only inside those fields. Each
field destination is decoded from the target for reference only; it is
not compared.

Result: 17 windows, 3,040 B, all **relocation-qualified**; raw-equal
credit falls from 3,040 B to 2,918 B, and 132 B are relocation bytes
(33 fields). No new windows; no gate change.

| Packet | Window | Raw-equal / size | Fields |
| --- | --- | --- | --- |
| token-keys-58693a0 | 0x283cbf0 | 79/83 | 1 |
| token-keys-58693a0 | 0x58693a0 | 79/83 | 1 |
| asset-keys-285c210 | 0x285c210 | 213/225 | 3 |
| asset-keys-285c210 | 0x58c08c0 | 213/225 | 3 |
| reserve-weight-handlers | 0x285e2d0 | 150/153 | 1 |
| reserve-weight-handlers | 0x58c2300 | 149/153 | 1 |
| reserve-weight-handlers | 0x58c23a0 | 149/153 | 1 |
| result-wrap-handlers | 0x273fdb0 | 205/208 | 1 |
| result-wrap-handlers | 0x534bc90 | 205/208 | 1 |
| result-wrap-handlers | 0x534bd60 | 205/208 | 1 |
| result-wrap-handlers | 0x543ae20 | 162/169 | 2 |
| user-flag-entry-532fc60 | 0x532fc60 | 96/104 | 2 |
| name-length-5342d80 | 0x5342d80 | 169/173 | 1 |
| name-stamp-532ebc0 | 0x532ebc0 | 177/181 | 1 |
| link-pair-58c06e0 | 0x58c06e0 | 225/232 | 2 |
| spec-clone-58c39e0 | 0x58c39e0 | 221/234 | 4 |
| class-gate-52562e0 | 0x52562e0 | 221/248 | 7 |

The owning packets keep their own verifiers (which still check placement
as a consistency test); their placed hex files are no longer window
sources. The limit-handlers packet was converted separately (574a214681).

Unknowns: callee bodies, unwind/CFI bytes, whole-module identity.

Replay
------

    python3 research/work-items/RE-010-node115-unplaced-relocations/build.py
    python3 -m unittest -v tests.test_action_dispatch_unplaced_relocations_115
    cd research/work-items/RE-010-node115-unplaced-relocations; sha256sum -c MANIFEST.sha256

`--write` regenerates bodies and relocations.json; `--register`
rewrites the 17 shard entries. offline.log records the commands and outputs.

Change types: non-ui
