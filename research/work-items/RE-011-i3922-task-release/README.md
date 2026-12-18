# RE-011 #3922 · How do the simulation tasks finish and release their results?

Component evm-rpc. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b3cb0dcbab plus the sibling [factory packet](../RE-011-i3922-simulation-spawn).
Static analysis only. The Rust probe is MIT, adapted from the result layouts
in [task-stages](../RE-011-i3922-task-stages/stage.rs). Dependencies retain
their original licenses.

## Evidence

- Change types: non-ui
- Proof of change: [records.json](records.json) contains the eight complete target FDEs, compiler symbols, raw differences, field bindings, unwind programs, LSDA bytes, negative builds, task tables and outgoing helpers. [release.bin](release.bin) stores six distinct unplaced compiler bodies. Offsets in the records reuse both twins.
- Test results: Two independent builds agree. The five already registered abort and shutdown callbacks are witnesses only. Swapping the stage, cell or output binding passes ordinary masking but fails target-informed placement. Shortened FDE, opcode, missing field, wrong TLS register, context displacement and panic-count corruption controls reject.
- Runtime logs: [offline.log](offline.log) records the comparison. Neither the probes nor the captured executables ran.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Python 3.12.3, pyelftools 0.33, Capstone 5.0.7 and GNU binutils 2.42.
Start with the two independent build directories from the factory packet,
including its locked tikv-jemallocator 0.6.0 builds. With those dependencies
cached, these are the full offline commands for fresh directories.

```sh
set -e
d=research/work-items/RE-011-i3922-task-release
p=research/work-items/RE-011-i3922-simulation-spawn
(cd "$d" && sha256sum -c MANIFEST.sha256)
for dir in work/spawn16a work/spawn16b; do
    bash "$p/build.sh" "$dir"
    bash "$p/range.sh" "$dir"
    bash "$d/build.sh" "$dir"
done
python3 -B "$d/release.py" work/spawn16a work/spawn16b >work/release17.log
cmp "$d/offline.log" work/release17.log
for pair in 2b1a8a0:2b1ab42 2b387e0:2b38b68 2b32450:2b32679 2b14fd0:2b15157 \
            2b1ad20:2b1afc2 2b33200:2b33588 2b31bc0:2b31ddf 2b15a80:2b15c67; do
    objdump -d -Mintel --start-address=0x${pair%:*} --stop-address=0x${pair#*:} artifacts/node/115/hl-node
done
```

The factory packet pins the two lockfile hashes and the Work harness.
[build.sh](build.sh) rebuilds Tokio 1.53.1 from the same lock with the
observed vendor path remapped at compile time. Without remapping, Cargo's
102-byte path to state.rs differs from the target's 69-byte path. This
affects panic metadata. Both the filenames and the 24-byte location
records are compared, including the filename pointer relocations.
Use --write to regenerate the two output files and --register to upsert
only the eight new dependency rows into the evm-rpc shard.

## Observations

ELF virtual addresses, exclusive ends. All eight use CIE 0x103d604.
The compiler frame comparisons cover CFA, sites and filters. The 93
exception sites also pass byte comparisons of the compiler LSDA sections.

| Route | Role | Extent | FDE | LSDA | Raw / bytes |
| --- | --- | --- | --- | --- | --- |
| call | join release | 0x2b1a8a0..0x2b1ab42 | 0x117ef5c | 0x2626ec | 563 / 674 |
| call | complete | 0x2b387e0..0x2b38b68 | 0x118251c | 0x265518 | 749 / 904 |
| call | cancel | 0x2b32450..0x2b32679 | 0x1181ba8 | 0x264b88 | 446 / 553 |
| call | read output | 0x2b14fd0..0x2b15157 | 0x117db04 | 0x261d5c | 331 / 391 |
| estimate | join release | 0x2b1ad20..0x2b1afc2 | 0x117eff4 | 0x262774 | 563 / 674 |
| estimate | complete | 0x2b33200..0x2b33588 | 0x1181d68 | 0x264d78 | 749 / 904 |
| estimate | cancel | 0x2b31bc0..0x2b31ddf | 0x1181a78 | 0x264a18 | 436 / 543 |
| estimate | read output | 0x2b15a80..0x2b15c67 | 0x117dcec | 0x261eac | 439 / 487 |

The factories at 0x2b3c190 and 0x2b3a8c0 select tables at 0x6449ab0
and 0x644a1e0. Follow the seven absolute compiler references and the
seven target RELATIVE entries in each. Slots +24 and +32 give the readers
and join releases. Slot +48 gives shutdown. Its call at +91 cancels and
its jump at +106 completes. The poll functions independently reach the
same pairs at 0x2b21a14/0x2b21a1c and 0x2b2a551/0x2b2a559.
The archive table 0x64494c0 contributes only an abort witness here.

At 0x2b1a8c0 the compare-exchange loop requires bit 3, clears it and
also clears bit 4 if bit 1 is clear. At 0x2b38800 completion toggles
the low two bits, checking the old running and complete bits. The
associated assertion strings at 0x94cfc6, 0x94cf2b and 0x94cf06
support the join-interest, running and complete interpretation.
The readers share the can_read_output slot 0x64dfe80 and panic text at
0x6068d2, with core.rs line 427 column 22. The call path copies 160
bytes and discriminates 0x8000000000000003 and its successor. The
estimate path transfers six aligned 16-byte chunks and distinguishes
tags 0x25, 0x26 and 0x27. The cancellation stores use the respective
join-error tags 0x8000000000000003 and 0x26.

## Implementation and limits

[output.rs](output.rs) models the layout with opaque payloads and
separate call and estimate builds. It does not compute a simulation.
The tags constrain size, alignment and available niches. They do not
establish the private Rust types. The untyped Vec control produces
547 bytes for both cancellations. The factory probe at a cold threshold
of 45 produces 646 and 874 bytes for release and completion.

One codegen unit, ThinLTO, -O, overflow checks, LLVM cold threshold 63
and memory access cost 6 reproduce release, completion and cancellation.
That build gives 241 and 344 bytes for the readers. Adding an inline
threshold of 400 gives the reader matches but changes both releases to
638 bytes. These are separate compiler comparisons. A single build
reproducing all callbacks remains open.

There are zero raw-equal bodies, eight relocation-qualified windows,
5,130 target bytes, 4,276 raw equal and 4,276/4,276 equal outside the
209 four-byte RELA fields and six three-byte GOTTPOFF rewrites. The six
unique compiler bodies total 3,552 bytes. The twins differ in linked
stage and cell targets. No first-party bytes or gate changes are claimed.
PC32, PLT32 and GOTPCREL entries use addend -4. The context load into
r12 or r13 relaxes to an immediate -0x1130. TPOFF32 panic cleanup uses
-0x460 plus 0 and 8. Every field is placed using the observed binding.
This checks consistency with the target, without predicting link layout.

The normal build's stage drops remain 168 bytes versus 216 and 214.
Reader builds differ at the drops for output (358/1036 and 316/388)
and stage (310/216 and 312/214). See the separate [call result](../RE-011-i3922-call-result)
and [stage](../RE-011-i3922-task-stages) comparisons. The poll bodies
are 1,581/2,614 and 1,524/2,534 in the normal build. Equal helper
lengths alone receive no credit. External GOT implementations, indirect
payload drops, whole-image TLS and unwind layout, and the full component
denominator remain open. Next isolate the worker return and stage
replacement in polls 0x2b215d0 and 0x2b29f80.
