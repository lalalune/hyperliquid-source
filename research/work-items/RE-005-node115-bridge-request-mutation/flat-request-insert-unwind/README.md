# RE-005 #3917 bridge request insertion unwind paths

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 847f2aa915c4ba3a57fc5a6899719181e8261b91. Linked ELF VAs.
The allocator comparison binds code operands but leaves the exceptional
successors of insert_mut untested. Does the same Rust build agree on
which calls transfer control to the destructor?

## Reproduce

Use the two direct builds from ../flat-request-allocator/README.md
through its manifest check, from the repository root. This run reused
those saved builds and rechecked that packet and flat-request-allocation-errors.
Rust 1.95.0 ThinLTO, GNU binutils 2.42, Python 3.12.3 and pyelftools 0.33.
Capstone version and linked file digest are in offline.log. Static only.

~~~sh
d=research/work-items/RE-005-node115-bridge-request-mutation/flat-request-insert-unwind
python3 -B "$d/replay.py" work/dir3917a work/dir3917b >work/iu3917
diff -u "$d/offline.log" work/iu3917
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Test results: The linked probes agree byte for byte. Every single low-bit change at each compared metadata byte failed. Truncated exception tables failed decoding.
- Runtime logs: offline.log contains the parent code replay, raw frame and table hex, target then build records, protected calls, dynamic links and controls.
- Proof of change: At 0x454e530 the protected interval [38,293) relative to entry covers grow, both wrap_copy calls and panic_fmt. Its cleanup starts at +295 (0x454e657). The call to 0x4532890 lies within [298,306) with action 1, filter -1 and pad +314 (0x454e66a), which calls through 0x64df4c0 to 0x1680cab. The interval [306,320) has no pad. It includes the resume call and the second panic path.

## Implementation and comparison

Reuse the entry-unwind packet's decoder. Bind symbols by object reference
and linked extent. For the five complete FDEs at 0x454e530, 0x455f840,
0x45789c0, 0x43bc210 and 0x43bd550, raw equality totals 306/344.
Zero raw-identical frames, five equal after checking and clearing only
the CIE distance and initial PC at +4..12 and the insert LSDA link at
+17..21. The two distinct CIEs agree on 28/32 and 24/24 bytes. Only
the former has a personality field (+19..23), resolved on both sides
before clearing. The latter is shared across four frames. The sole LSDA
matches 28/28 without masks. No code or metadata registration requested.

## Results and limitations

These are static exception routes. No assertion that every covered
call can unwind. The linked probe's simple row destructor is 44 bytes
versus 204 on target. An exploratory nested layout with two owning
indexes produced 390 bytes, also unequal. Neither establishes ownership
equivalence. No runtime, personality body, full bridge or gate claim.
Next compare the destructor's exception table with the registered
signature-row build and resolve the backing release on unwind.
