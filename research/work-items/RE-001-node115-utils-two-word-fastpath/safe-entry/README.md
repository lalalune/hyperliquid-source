# RE-001 #3929 — identify the shared startup value producer

Node-runtime dependency, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Built at bebb19f7cfa51d1d0fb3da75f12efffed7ac5dab and replayed at
b2b71bb251f544a1542bbabd55a2edf85c98a531. MIT analysis, clap 2.34.0
compiler output under its MIT terms.

## Reproduce

Change types: non-ui

Test results: Linux x86-64, cargo/rustc 1.95.0, Python 3.12,
Capstone 5.0.7, binutils 2.42, cached offline crates. From root

~~~sh
q=research/work-items/RE-001-node115-utils-two-word-fastpath/safe-entry
bash "$q/build.sh"
python3 -B "$q/check.py" >work/entry-check.log && cmp work/entry-check.log "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Runtime logs: [offline.log](offline.log) records static checks, compiler
hex at offset zero, placed hex, disassembly and final JSON. No node,
visor or probe execution.

## Evidence

Proof of change: the RE-005 chain-origin-writers value producer at
0x165de90..0x165dfaa (file 0x165ce90) matches App::get_matches_safe
in full. Slots used by 0x2ae430b and 0x2b7b6b8 resolve to this FDE.
The 592-byte copy is the App passed by value. The wrapper passes
rsp+40 and rsp+8 as App and borrowed ArgsOs, preserving caller output
in RBX. After dropping App it releases each remaining nonzero-capacity
string and finally capacity times 24 bytes. Unwind uses separate
IntoIter drop at 0x1675a40. This links src/hl-node/src/main.rs main's
argument collection role to the two first-party paths. Its args()
UTF-8 conversion differs from the observed OS-string input.

## Implementation and comparison

The adjacent argv-parser probe now retains the public consuming method
in two isolated locked releases with ThinLTO and overflow checks.
Use the prior argv-handoff slot and argv-parser consumer entry, existing
linked drops, allocator and panic windows, dynamic memcpy and unwind
records. All 12 compiler fields use S+A-P. Rebinding each by one
and shifting the target fail. No masks.

## Results and limitations

244/282 raw, 282/282 placed. Register once as clap dependency.
No new helper credit. The prior borrowed-argv result replayed unchanged.
The inner consumer now measures 1354 versus the earlier 1373 and target
1379. The six-byte delta was not a unique cleanup difference. No
first-party identity or gate. Next trace how both callers route errors
when the parser skips the chain extractor.
