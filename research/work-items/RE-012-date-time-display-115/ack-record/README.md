# RE-001 #3906 Foundation • BugAlertAck JSON record

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
base b818f97961e9a32a149684bc70610a0c64dd05db. MIT Rust in
src/node115-date-time-display/src/{bug_ack,token_stamp}.rs.

## Evidence

Change types: non-ui

Proof of change: the earlier standalone timestamp reader now also works
through Deserialize inside a typed map or positional record. The full
FDEs and field relocations in [offline.log](offline.log) establish the
application schema independently of the derive macro. ELF text file
offset is VA less 4096, relocated field table less 8192, literals at VA.
At 0x151b232..258 the caller passes BugAlertAck (11 bytes at 0x465b03)
and two names from 0x63fc198. The table uses 0x465b0e for code_location,
while the missing-field path uses its distinct copy at 0x4680ab.
0x15969bb..a85 recognizes both keys by length and paired word comparisons.
The capacity sentinel and zero date detect duplicates before the colon.
0x1596aea skips unknown values. Map calls 0x1596b72/0x1596bc5 and sequence
calls 0x1596c90/0x1596e7e select the owned string reader 0x1596700 and
timestamp reader 0x15961f0. The latter feeds 0x15711c0 (token-stamp and
fixed-items packets). 0x1596d4c..d6a commits string words at 0/8/16 and
date/clock at 24/28. The caller indexes by 40 at 0x151b1e5..208.
The Rust type models field placement, without promising String ABI.

## Reproduce

From repository root with work/ available run

```bash
set -eo pipefail
p=research/work-items/RE-012-date-time-display-115/ack-record
python3 "$p/replay.py" | diff - "$p/offline.log"
python3 "$p/compare.py" | diff - <(cat "$p/comparison.json" "$p/test.log")
python3 "$p/../token-stamp/compare.py" | tail -2 | diff - "$p/../token-stamp/test.log"
```

Runtime logs: offline.log includes tool versions and 12 displacement
mutations rejected by FDE hashes. [test.log](test.log) runs only local
Rust. Locked offline src/node-runtime build, rustc 1.95.0 edition 2024
-O, checked overflow, abort and inline threshold 35. Chrono bench cfg
warning persists. No captured execution.

Test results: 17228 cases against a Chrono 0.4.38 reference with packed
year flags from ELF, identical cursors, values or error categories and
messages. Both share serde derive and serde_json, so six separate
diagnostics, escaped-key delimiter and layout assertions check the
static interpretation. Earlier token-stamp rerun passed 956 controls
and 8896 comparisons. Only source and object hashes changed in its
report (new object 31fbf8a66bf7ef5c5c987cd6aeef140eaedee70c6fccaa43e46d1600dfa0f320).
Its 327 vs 316 mismatch persists. Prior logs remain historical.

[comparison.json](comparison.json) retains two identical object emissions,
compiler hex and relocations including two deserialize_str sites.
1858 vs 2643 bytes, different unwind strategy and helper boundaries.
No aligned score, normalization, callee closure, registration or gate.
Next reconstruct vector accumulation and failure cleanup at 0x151b190.
