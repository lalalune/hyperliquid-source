# RE-010 #3924 • Inner router result conversion

Component action-dispatch, Linux x86-64 #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision fdc5f7f63d9a9556c106652c6bf5a99eb8df04b8.
Static observation and independent Rust comparison. No gate or byte registration.

## Reproduce from the repository root

```sh
q=research/work-items/RE-010-node115-dispatch-switches/result-flow
python3 "$q/check.py" > "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Python 3 with Capstone 5.0.7 and rustc 1.95.0 (59807616e).
Parent verify.py builds roots.rs and slots.rs twice with edition 2021,
opt-level 3 and overflow checks, using src/action-dispatch/src/dispatch.rs
directly without Cargo or external Rust dependencies. Only synthetic Rust
tests execute. The script overwrites paths.json. Initial make verify and
catalogue-check passed on the working revision.

## Evidence and limits

The parent comparison ended at the first handler call for each argument
path. This follows the returning edge of every Result-returning handler,
including GOT calls and both deposit forms. The parent rechecks the FDEs
[0x2bdbaa0,0x2bdcb65) and [0x55f99b0,0x55faa79), tables at 0x60a360 and
0x927b08, and call sites in ../arms.tsv. In paths.json each row gives
variant, call, word comparison and timer join. Target keys are ELF VAs,
source keys are ET_REL function offsets. Instruction hex is unmasked.

The caller supplies rsp as the result pointer. Following both equality
edges for each of 26 pairs establishes 52 matching paths. A word equal
to 0x1a2 sets the reply byte at +0x70 to 14. Inequality sets 15 and
moves all 112 bytes in order from rsp to rsp+0x80. Untouched bytes are
unspecified. Symbolic byte origins distinguish duplicate or missing lanes.
Changing the comparison to 0x1a1 and duplicating lane +0x50 in place of
+0x60 independently fail. Direct withdrawal checks at 0x2bdc3a2 and
send at 0x2bdbdcd diverge structurally from the shared check at 0x2bdc8e6.
Both Rust builds share one test per router. Extents remain 4173/4293 and
4177/4297. No normalization or aligned credit. The comparison assumes
normal handler return and the observed result ABI. It does not establish
handler implementations, validity of arbitrary error tags, unwind behavior
or final output identity. Next trace the clock branch and caller return copy.
