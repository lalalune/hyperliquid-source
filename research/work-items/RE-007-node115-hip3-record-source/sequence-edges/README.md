# RE-010 #3920 HIP-3 buffered pair and sequence edges

dex-registry, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 734a0f493f645e8838a0fb180641c98b74fb9ed0. Static ELF VAs.

## Evidence

Change types: non-ui

Proof of change: RE-010-dex-sub-deployer-loop placed the association
and loop, recording separate helper comparisons. This replay follows
the concrete Rust collect_seq symbol into its buffered serializer and
sequence end, enforcing one object definition per shared destination.
It connects the catalogue's generic Fam36 at 0x2bc6150 to the inner
action writer reached via 0x2255cce, 0x22928b6 and 0x2bc7889.

At 0x2255a8e the high length word sets flags used at 0x2255acd.
Nonzero selects initial capacity 128. The staged pair gets the compound
in RCX. Its byte +28 selects between calling 0x25e7c10 with count two
and appending 0x92 directly. Both successful paths install the sentinel
before the key. At 0x22928d0 the value writer routes to 0x2228ba0 via
a tail jump. The finalizer branches at 0x2299a04 to return success
without another marker. Key or value failure skips that finalizer.
The caller increments +32 only on success, checking u32::MAX first.
The overflow site resolves to encode.rs 525:17. At 0x227e2e0 the
ordinary sequence ends immediately on sentinel. Otherwise the count
at +32 feeds the fallible header writer through the serializer at +40
before the buffered copy via the memcpy slot.

## Reproduce

From root run
`python3 -B research/work-items/RE-007-node115-hip3-record-source/sequence-edges/check.py`.
The recorded run used two prebuilt folders. To repeat with fresh folders
at the same depth under ignored work, run from root in bash

~~~bash
d=research/work-items/RE-007-node115-hip3-record-source/sequence-edges
for folder in work/i3920/{seq,seq2}; do
    python3 -B - "$folder" <<'PY'
import runpy, sys
from pathlib import Path
runpy.run_path('research/work-items/RE-010-dex-sub-deployer-loop/census.py')['build'](Path(sys.argv[1]).resolve())
PY
done
python3 -B "$d/check.py" work/i3920/{seq,seq2}
~~~

Rust 1.95.0, LLVM 22.1.2, Python 3.12.3, pyelftools 0.33, Capstone
5.0.7. Existing MIT association.rs and batch 10 harness, same locked
offline release build as census.py, ThinLTO, 24 library units, import
limit 100, v0 mangling and its two disposable inline changes. Cargo
warned about unused MarkerWriteError and two jemallocator target cfg
values. Neither built nor captured executables run. Build paths can
change symbol hashes. Only numeric LLVM private suffixes are abbreviated
in printed names after lookup. The code comparison uses no such edits.

## Results and limitations

Test results: Both builds gave identical unplaced bytes for all 15
candidates. Thirteen complete STT_FUNC/FDE pairs matched 9,216/9,731
raw bytes and 9,731/9,731 with 135 signed PC-relative operands placed.
Only Marker::to_u8 matched raw in full. No other masks. CFI, CIE and
applicable LSDA checks passed via RE-010-dex-cap-tree. Each operand
and entry mutation, plus substituting the direct key writer, broke
equality. Table RELA targets matched all 16 outer and eight inner
signed offsets and rejected bit flips. Nine referenced strings match,
including setFundingClamps at merged offset 144. Eight dynamic slots,
the unwind PLT edge and panic location are checked separately.

Runtime logs: [Offline record](offline.log) preserves target instructions,
object bytes, placements, data and failures. The buffered address
collection compiled to 1,184 bytes against 701 at 0x2228ba0, and
the buffered tuple end to 346 against 324 at 0x22999e0. Their incoming
calls are bound, with no body credit. Observed destinations constrain
placement. Direct siblings outside this traversal, allocator bodies,
dynamic implementations, vtables and whole-ELF identity remain open.
No new windows or gate requested. Next isolate the buffered address
formatter and compare its inlining against the 701-byte specialization.
