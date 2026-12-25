# RE-012 #3911 Which frame reader calls have local landing pads?

Transport, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference 2fd28318718303420de6dd3a8cf8fca342ea1533.

## Reproduce

From repository root with Python 3.12.3, pyelftools 0.32, Capstone 5.0.7.
Reuse the locked Rust 1.95.0 offline object builds and verifier settings
from [RPC](../../RE-006-i3911-transport-dec24-frame-poll/verify.py)
and [listener](../../RE-006-i3911-transport-dec24-listener-frame-poll/verify.py).
Use a fresh output directory. Static only.

    q=research/work-items/RE-012-i3911-lz4-decoder/reader-call-sites
    export PYTHONPATH=work/lzproof/py
    mkdir -p work/polls3911
    python3 -B "$q/build.py" >work/polls3911/rebuild.log
    cmp work/polls3911/rebuild.log "$q/build.log"
    python3 -B "$q/check.py" >work/polls3911/replay.log
    cmp work/polls3911/replay.log "$q/offline.log"
    (cd "$q" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: The prior records blanked the CIE distance. Fresh
objects now retain it and agree across two builds per reader, including
the full text, emitted relocation lists, FDE and exception table.
At each ELF VA place the CIE distance at +4, initial PC at +8 and
LSDA reference at +17. Both point to CIE 0x103d604 with personality
through 0x64efa28. No masks. Review these four metadata ranges for
registration after overlap checks.

| Reader | FDE VA | Raw then placed | LSDA VA | Raw |
|---|---|---|---|---|
| 0x5ab4390 | 0x13ae534 | 73 then 84/84 | 0x3eea60 | 400/400 |
| 0x2b788e0 | 0x1185f50 | 73 then 84/84 | 0x269eec | 364/364 |

Test results: [build.log](build.log) and [offline.log](offline.log)
include original object records, placed target bytes, all call VAs,
bytes, function-relative half-open rows with pad and action, and
absolute pads. Linear decode covers both FDEs. Of 99 and 90 calls,
70 and 64 have local pads, 18 and 16 have explicit zero pads,
11 and 10 lie outside rows (calloc, sdallocx or panic_in_cleanup).
All 932 individual low-bit flips break exact metadata equality.

Both decoder calls through 0x64e7790 resolve to 0x477f8c0 and select
0x5ab59ee and 0x2b79ce1. The following recorder calls through
0x64e7798 resolve to 0x47855c0 and select different cleanup entries
0x5ab59f8 and 0x2b79ceb.

## Limits

The Rust callers still use a decoder stand-in. These checks establish
target destinations and local cleanup selection, without proving a
joint link, runtime reachability or unwind behavior outside the rows.
No extra text or gate credit. Next trace ownership of the two buffers
from these four landing pads to resume.
