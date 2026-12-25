# RE-006 #3911 · Unwind records of nine transport windows

- Component: `transport`. Also holds the checker [closure.py](closure.py) that [the storage packet](../RE-009-node115-storage-unwind-closure-dec24/README.md) uses.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Harness objects are kept, never linked or run.
- Claim: observation. No code window is registered and no gate changes.

## Question

Nine registered transport windows matched in code but had no compared unwind record. Do their `.eh_frame` FDE, CIE,
personality and `.gcc_except_table` entry equal #115?

## Result

All nine are equal ([records.json](records.json), [results.tsv](results.tsv)); 20,766 code bytes, 684 FDE bytes,
1,421 exception table bytes. None needed an extra function against end-of-object padding.

| Window | Harness | Source packet |
| --- | --- | --- |
| 0x2a9dcd0 | `accept` | RE-001-node115-bytes-1111-b |
| 0x5b270c0 | `connect` | RE-001-node115-bytes-1111-b |
| 0x2aaece0, 0x2ae0100, 0x2b69d20, 0x2c8a330, 0x2cb1eb0 | `request-polls` | RE-012-i3911-gossip-request-polls |
| 0x5a6a640 | `request-inlined` | RE-012-i3911-gossip-request-inlined |
| 0x4761d30 | `alert` | RE-002-node115-config-median-user-state-readers |

Each check: the compiled code equals #115 outside relocation fields (this binds the function to the window); then
range, CFA program, CIE, personality, exception table and type entries are equal field for field; the
`.eh_frame_hdr` entry of the function names that FDE; and each of the 146 relocated direct calls and jumps goes, in
#115, to an FDE start or a PLT entry. Ten corruption controls are rejected ([offline.log](offline.log)).

## Harnesses

The sources are those of the packets above, unchanged. Only the Cargo roots are new: every dependency is a path to a
crate already in the repository, so the lock files name no registry and build from an empty `CARGO_HOME`.
[stubs/](stubs/) holds two empty Windows crates (never compiled for Linux) and a signature-only `lz4_flex`, because
0.14.0 is not vendored. The stand-in is a build device and says nothing about the codec; the code equality above shows
that these functions do not depend on it.

## Limits

- Records are equal for this compiler output; relocation placement, called functions and data are separate questions.
- `tools/unwind_registry.py` imports only `RE-002-i11364-unwind-sweep-*` ledgers, so its summary does not count these.
  It also lists more transport windows without a verdict than these nine; they are not examined here, so this packet
  does not show that every transport window has an equal record.

## Reproduce

    p=research/work-items/RE-006-node115-transport-unwind-closure-dec24
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # every harness twice, about 80 s on 16 cores
    python3 -m unittest tests/test_transport_4of4_dec24_unwind_115.py
