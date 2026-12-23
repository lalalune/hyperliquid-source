# RE-005 #3907 · Which nested response fields reach the tag 5 writer?

Serialization, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base fe173a1e7c1d48cf2f71f789a92a438a5aa11b94.

## Reproduce

Bash from root, Python 3.12.3, Capstone 5.0.7, Rust 1.95.0.
This reuses the adjacent RPC Rust probe, static interpreter driver and
formatter sink. Only the rebuilt probes execute.

    set -eu
    p=research/work-items/RE-005-node115-serialization-behavior-emulation/rpc-nested-tags
    bash "$p/../rpc-tag-output/build.sh"
    python3 -B "$p/replay.py" work/i3907/rpc-{a,b}/probe >work/i3907/nested.log
    cmp "$p/offline.log" work/i3907/nested.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: outer tag checks stopped before these nested branches.
In the compiled response FDE [0x5aac7c0,0x5aacc22), ELF VA calls
0x5aac941 and 0x5aac9f2 both resolve to the compared u32 reader
0x5821150. The status option loads a single byte at 0x5aac85e.
All three errors reach the same return slot at +8.

| Prefix hex | Invalid single bytes | Name VA and size | Bounds VA | Charge |
| --- | --- | --- | --- | --- |
| 00 | 2..250 | 0x93c428, 156 | 0x451270 | 8 |
| 0001 | 7..250 | 0x93c560, 17 | 0x451c60 | 12 |
| 02 | 2..255 | 0x917481, 52 | 0x451270 | 5 |

The first two lengths come from the upper words at 0x450660 and
0x451730 via shufpd immediate 2. The status option and Result share
0..=1. ClientBlocksError permits 0..=6. Swapping the two bounds
references in separate replays changes both outputs. Reducing the
status length by one changes its output too. Replacing record bytes
1..3 together preserved all four formatting modes on the last input
of each sweep. Those bytes vary even for equal error tags.

Runtime logs: [offline.log](offline.log) uses rpc-tag-output columns.
Sweep rows give input hex, unmodified record hex, remaining length and
charge. Each suffix 01000000 must remain intact.

## Implementation and comparison

Test results: both identical release probes matched all 747 compact
writer and cursor comparisons (249 + 244 + 254), plus 300/300 selected
traces covering 15 fixtures with widened tags and writer failures.
The existing response and two reader bodies match raw across 1,658
bytes, with 8,161 existing formatter-side bytes rechecked. Zero masks.

## Results and limitations

Static composition proves the selected field and writer behavior.
No direct producer-to-formatter call, successful payload decoding,
unwind behavior, new registration or gate is claimed. Next compare
the reader's invalid marker propagation through the same nested exits.
