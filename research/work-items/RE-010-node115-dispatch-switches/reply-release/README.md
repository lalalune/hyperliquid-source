# RE-010 #3924 • Reply release at three dispatch landing pads

Action dispatch, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 45b51d092b525c7a127fa2bd095ee5a5afe8ff0d. Static ELF comparison and
synthetic Rust tests. No node execution.

## Reproduce

From the repository root with rustc 1.95.0 (59807616e), Python 3 and
Capstone 5.0.7, run

```sh
q=research/work-items/RE-010-node115-dispatch-switches/reply-release
sha256sum -c "$q/inputs.sha256"
python3 -B "$q/check.py" > "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

The earlier unwind packet ended at an opaque release hook. Replay replaces
that hook in the temporary roots.rs build with hooks.rs, retaining the
elapsed calculation. A typed match borrows the error at +16 for tag 15
and otherwise forwards the original pointer. The two terminal hooks are
opaque. The new tests check all three harness variants and inject failures
at the first clock, last clock and record operation in each router. Only
the last two stages release one reply, consistent with the target LSDAs.

Default opt-level 3 with overflow checks and edition 2021 emitted an
18-byte conditional tail jump variant. Disabling LLVM branch folding
produced identical 19-byte selectors in two builds. This flag is an
experimental comparison setting. Original compiler options remain unknown.

| Complete FDE start | Error edge | Other edge | Raw | Placed |
|---|---|---|---|---|
| 0x2c820a0 | 0x2c94f00 | 0x2c9b9d0 | 13/19 | 19/19 |
| 0x5620aa0 | 0x5630000 | 0x56374e0 | 14/19 | 19/19 |

Propose both distinct windows for controller registration using results.json
with source hex, target file offsets, hashes and PLT32 fields +10 and +15,
addends -4. No masks. No raw-equal functions. Both complete placed bodies
match. The caller relocations reproduce calls at 0x2bdb212, 0x2bdcb52
and 0x55faa66 when placed at the corresponding landing pads. Mutating the
tag, conditional skip, payload offset, either displacement or swapping
destinations breaks each comparison. All four destinations have verified
FDE starts. The 842-byte and 513-byte downstream bodies remain unresolved.

The new inner caller extents are 4323 and 4327, each 30 bytes over target.
No whole-router credit or gate requested. Next isolate the residual layout
differences under this compiler setting.
