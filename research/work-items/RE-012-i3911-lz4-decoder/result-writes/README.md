# RE-012 #3911 | What does the LZ4 decoder publish to the two frame readers?

Transport, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference revision 6678cb6ab33ac00f065c5ff38d2116eebd7cc8d0.
Scope is the indirect result of the existing independent decoder comparison.

## Reproduce

From repo root on Linux x86-64 with Python 3.12, Capstone 5.0.7 and
pyelftools 0.32 (here installed below work/lzproof/py). Static reads only.

    p=research/work-items/RE-012-i3911-lz4-decoder/result-writes
    PYTHONPATH=work/lzproof/py python3 -B "$p/check.py" >work/3911-result
    cmp "$p/offline.log" work/3911-result
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: [Both readers](../reader-ownership/README.md) previously
assumed a completed result at the decoder call through 0x64e7790.
[Replay](check.py) now follows the incoming RDI and the saved copy at
rsp+0x30 to every explicit result store in [0x477f8c0,0x4780322).
It finds the unique recorded FDE in .eh_frame at ELF VA 0x12c8354,
decodes the PC-relative start, range and LSDA reference and compares
the table at 0x34e8ac with the [paired build record](../records.json).
All addresses are ELF VAs. The trace includes the body hash and raw
instructions carrying the tracked values.

| Path | Stores in order | Return |
|---|---|---|
| Success at 0x477ff84 | +0 zero-extended prefix, +8 allocation or 1, +16 unsigned min of sink position and prefix | original RDI in RAX |
| Short at 0x477ffd3 | +8 result of 0x4775f10, +0 high bit only | same |
| Limit via 0x4780247 | +8 result of 0x4775b40, +0 high bit only | same |
| Decode via 0x47800e3 | +8 result of 0x477e770, +0 high bit only | same |

No store initializes +16 on an error. The branchless clamp uses
cmp at 0x477ff78 and cmovae at 0x477ff7b. This does not establish that
the sink position can exceed capacity. The zero-capacity pointer is
the immediate 1 at 0x477f92a. The other path uses slot 0x64df598,
identified as calloc by the parent comparison.

Test results: [offline.log](offline.log) records 2,281 distinct states,
596/603 instructions visited including cleanup entries, seven skipped
alignment NOPs, five ordered outcomes and seven rejected byte changes
to clamp condition, destinations, sentinels and limit helper. Mutations
run on an in-memory copy after authenticating the unmodified input.

## Implementation and limits

The worklist takes both branch edges, seeds the recorded landing pads
separately and stops on ud2, resume or return. It tracks selected whole
register moves, fixed stack words and call returns under SysV clobbers.
This is a result slice for this body. It assumes disjoint buffers and
stack, helpers respecting the ABI and the saved result slot, and takes
the sink position as input. It does not evaluate token arithmetic,
prove path feasibility, or interpret unreachable returns from panic
helpers. Neither trap nor resume carries result writes. No new build,
mask, relocation, helper identity, duplicate registration or gate.
Next compare the Rust stream result capacity and logical length with
the sink updates for terminal literals.
