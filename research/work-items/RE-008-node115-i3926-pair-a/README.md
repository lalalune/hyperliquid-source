# RE-008 #3926 · Which iterator does the second vote rule call?

**Consensus, worker a.** Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial checkout `ad09a43daae7968257e53642b9a83bf38569deaf`. The shared checkout
advanced during analysis. Source and validation base
`7e3a3e2f96ee21726add273531791fe1555c8eb8`. New code MIT. Only this packet
and ignored `work/i3926-pair-a/` are used for output.

## What changed

The [vote probe](../RE-008-node115-vote-quorum-variants/README.md) used a
stand-in for the second rule. The [standalone predicate](../RE-008-node115-stake-count-gate/member-count-2738a80/README.md)
matched its instructions with a 381-byte local helper and different overflow
metadata. The [ABCI comparison](../RE-009-node115-abci-support-count/README.md)
already showed a related sum for **0x2738c80**. Here the consensus caller,
the actual strict count rule at **0x2738a80**, and the complete iterator it
calls all match together in one Rust archive. The two call relocations select
the compiled definitions by symbol, including the alias of the map iterator.
No wrapper, alternate iterator body or captured bytes enter the build.

## Reproduce

From repository root on Linux x86-64 with Python 3.10+, GNU binutils, grep,
sha256sum and locally installed rustup toolchain 1.95.0, run

```sh
p=research/work-items/RE-008-node115-i3926-pair-a
w=work/i3926-pair-a
mkdir -p "$w"
sha256sum artifacts/node/115/hl-node
python3 -B "$p/verify.py" > "$w/records.json"
python3 -O -B "$p/verify.py" > "$w/repeat.json"
cmp "$w/records.json" "$w/repeat.json"
cmp "$p/records.json" "$w/records.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[verify.py](verify.py) replaces only the harness function in scratch with
[count.rs](count.rs). It invokes rustc sequentially on the existing local
base crate and probe, using the harness dependency pair in its Cargo.lock.
No Cargo resolution. Both use rlib, -O and checked overflow. Base uses edition
2024 and eight codegen units. The probe uses edition 2021, PIE, six units and
`-Cllvm-args=-import-instr-limit=60`. Scratch and checkout paths are remapped.
These are experimental settings. Only [tests.rs](tests.rs) linked against
the fresh rlibs executes. No captured execution or network.

## Evidence

Change types: non-ui

Proof of change: [records.json](records.json) retains complete unlinked and
target bytes, ELF fields, symbols, file hashes, FDEs, call bytes and dynamic
slots. All ranges are half-open original ELF VAs, with .text file offset
equal to VA minus 0x1000. Calls at 0x28b28b9 and 0x28b296e reach the quorum
caller. Its second key collection call at 0x28aa2a3 precedes E8 at
0x28aa2b1 to the predicate. That predicate's E8 at 0x2738b30 reaches the
534-byte map iterator. Three iterator symbols share the same object section
and value. Replay uses the symbol named at +0xb1.

| Whole FDE and STT_FUNC | Raw equal | Equal outside fields | Equal after placement |
|---|---:|---:|---:|
| 0x28aa050..0x28aa36e quorum | 758/798 | 758/758 | 798/798 |
| 0x2738a80..0x2738c7f count | 487/511 | 487/487 | 511/511 |
| 0x2387b20..0x2387d36 next | 518/534 | 518/518 | 534/534 |

Zero raw-equal bodies, three relocation-qualified, zero unmatched in this
three-body comparison. Only the 20 actual four-byte RELA fields are excluded
in the middle column. The last column applies destination or slot minus
field VA minus four at captured placements. Each FDE's range and CFI bytes
match, excluding CIE/PC references and LSDA pointers. The two LSDA sections
match at 0x23fd5c (52 bytes) and 0x214bfc (16 bytes). CIE and personality
closure remain open.

The double member reference, copied 20-byte keys and checked sum are inferred
Rust choices. The zero arm precedes iteration. Each membership hit contributes
one, with strict ordered comparison against fraction times member count.
The overflow edge now has the same Location record at 0x643b488 including
the relocated filename, accum.rs line 204 column 1. The two iterator Locations
likewise match navigate.rs lines 534 and 161. Both conversion constants match.

Runtime logs: [validation.log](validation.log) captures both runs and tools.

Test results: The two six-unit builds agree within each run.
An initial comparison across temporary roots differed only in the vote
archive hash. All six extracted objects agreed. The verifier checks both
archives within each run and logs the path-dependent vote archive hash
separately for each run. The JSON comparison retains every object hash.
Two Rust tests pass, including
signed zero, empty and nonfinite cases, and 1,025 tree sizes at the threshold
and both neighboring floats. All 1,843 single-byte low-bit mutations fail full
placed equality. Redirecting either direct edge to the similar 0x2738c80 or
0x37c5980 fails. Eight units preserve the predicate bytes but shorten the
selected iterator to 502 bytes. Its complete unequal body is retained
separately without aligned credit.

## Results and limitations

The registry already covers the caller and iterator. There is no entry at
0x2738a80 at the validation base. No new coverage or gate requested. This
checks one call chain. The earlier weight rule remains a stand-in and the
temporary collector and dying_next still differ in extent (293 vs 1,177 and
673 vs 938 bytes). The drop helper, imports, runtime behavior, private types,
original build, remaining data and whole ELF remain open. The encoder at
0x25fbb90 remains unequal. Central checks belong to the coordinator. Next,
reproduce the actual 0x22bdfa0 collector in this same quorum build.
